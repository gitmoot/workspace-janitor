package collect

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gitmoot/workspace-janitor/internal/core"
)

// fakeProc builds a procfs-shaped fixture so process reference collection is
// tested without reading the machine's real process table.
func fakeProc(t *testing.T, entries map[string]map[string]string) string {
	t.Helper()
	procRoot := t.TempDir()
	for pid, links := range entries {
		dir := mustMkdir(t, filepath.Join(procRoot, pid))
		for name, target := range links {
			if name == "comm" {
				mustWrite(t, filepath.Join(dir, "comm"), target+"\n")
				continue
			}
			mustSymlink(t, target, filepath.Join(dir, name))
		}
	}
	return procRoot
}

func TestProcessReferencesProtectEntries(t *testing.T) {
	root := t.TempDir()
	used := mustMkdir(t, filepath.Join(root, "in-use"))
	idle := mustMkdir(t, filepath.Join(root, "idle"))

	opts := fixtureOptions(root)
	opts.Processes = true
	opts.ProcRoot = fakeProc(t, map[string]map[string]string{
		"4242":      {"cwd": filepath.Join(used, "src"), "exe": "/usr/bin/node", "comm": "node"},
		"not-a-pid": {"cwd": idle},
		"self":      {"cwd": idle},
	})

	result := run(t, opts)

	usedEntry := entryFor(t, result, used)
	if !hasProtection(usedEntry, core.ProtectActiveProcess) {
		t.Errorf("a directory holding a live process CWD is not protected: %+v", usedEntry.Protections)
	}
	if !hasSignal(usedEntry, "process_cwd") {
		t.Errorf("process evidence missing: %+v", usedEntry.Evidence)
	}
	detail := ""
	for _, evidence := range usedEntry.Evidence {
		if evidence.Signal == "process_cwd" {
			detail = evidence.Detail
		}
	}
	if !strings.Contains(detail, "pid 4242") || !strings.Contains(detail, "node") {
		t.Errorf("evidence detail = %q, want the pid and process name", detail)
	}

	idleEntry := entryFor(t, result, idle)
	if hasProtection(idleEntry, core.ProtectActiveProcess) {
		t.Errorf("non-numeric procfs entries must be ignored: %+v", idleEntry.Protections)
	}

	report := reportFor(t, result, CollectorProcesses)
	if report.Visited != 1 {
		t.Errorf("visited = %d, want only the numeric pid inspected", report.Visited)
	}
}

// The collector must not read the command line or environment of a process:
// both routinely carry credentials.
func TestProcessCollectorReadsNeitherCmdlineNorEnviron(t *testing.T) {
	root := t.TempDir()
	used := mustMkdir(t, filepath.Join(root, "in-use"))
	procRoot := fakeProc(t, map[string]map[string]string{
		"77": {"cwd": used, "comm": "worker"},
	})
	secret := "SUPER_SECRET_TOKEN=abc123"
	mustWrite(t, filepath.Join(procRoot, "77", "cmdline"), "worker --token=abc123")
	mustWrite(t, filepath.Join(procRoot, "77", "environ"), secret)

	opts := fixtureOptions(root)
	opts.Processes = true
	opts.ProcRoot = procRoot

	result := run(t, opts)
	assertNoSecretRecorded(t, result, "abc123")
}

// stubAgents is a registered-agent adapter fixture.
type stubAgents struct {
	name string
	dirs []AgentRef
	err  error
}

func (s stubAgents) Name() string { return s.name }

func (s stubAgents) ActiveDirectories(context.Context) ([]AgentRef, error) {
	return s.dirs, s.err
}

func TestRegisteredAgentDirectoriesAreProtected(t *testing.T) {
	root := t.TempDir()
	agentDir := mustMkdir(t, filepath.Join(root, "agent-worktree"))
	other := mustMkdir(t, filepath.Join(root, "plain"))

	opts := fixtureOptions(root)
	opts.AgentSources = []AgentSource{stubAgents{
		name: "gitmoot",
		dirs: []AgentRef{{Agent: "reviewer-1", Path: agentDir, Detail: "job local-review-1"}},
	}}

	result := run(t, opts)
	entry := entryFor(t, result, agentDir)
	if !hasProtection(entry, core.ProtectRegisteredAgent) {
		t.Errorf("registered agent directory is not protected: %+v", entry.Protections)
	}
	if hasProtection(entryFor(t, result, other), core.ProtectRegisteredAgent) {
		t.Error("an unrelated directory was protected as an agent directory")
	}
	if report := reportFor(t, result, CollectorAgents); report.Status != core.CollectorRan || report.Recorded != 1 {
		t.Errorf("agents report = %+v", report)
	}
}

// An agent registry that cannot answer leaves agent occupancy unknown, which
// must be reported rather than read as "no agents".
func TestAgentSourceFailureIsReportedAsUnknown(t *testing.T) {
	root := t.TempDir()
	mustMkdir(t, filepath.Join(root, "worktree"))

	opts := fixtureOptions(root)
	opts.AgentSources = []AgentSource{stubAgents{name: "gitmoot", err: errors.New("daemon unreachable")}}

	report := reportFor(t, run(t, opts), CollectorAgents)
	if report.Status != core.CollectorPartial || report.Unknowns != 1 {
		t.Fatalf("agents report = %+v, want partial with one unknown", report)
	}
	if !strings.Contains(report.Detail, "daemon unreachable") {
		t.Errorf("detail = %q, want the adapter failure named", report.Detail)
	}
}

func TestServiceReferencesProtectEntries(t *testing.T) {
	root := t.TempDir()
	service := mustMkdir(t, filepath.Join(root, "service"))
	cronTarget := mustMkdir(t, filepath.Join(root, "backup"))
	pm2Target := mustMkdir(t, filepath.Join(root, "web"))
	unrelated := mustMkdir(t, filepath.Join(root, "unrelated"))

	systemdDir := t.TempDir()
	mustWrite(t, filepath.Join(systemdDir, "fixture.service"), strings.Join([]string{
		"[Service]",
		"WorkingDirectory=" + service,
		"ExecStart=-/usr/bin/env node " + filepath.Join(service, "server.js"),
		"Environment=API_TOKEN=shhh-do-not-read-me",
		"EnvironmentFile=/etc/fixture.env",
		"",
	}, "\n"))
	mustWrite(t, filepath.Join(systemdDir, "ignored.timer"), "WorkingDirectory="+unrelated+"\n")

	cronDir := t.TempDir()
	mustWrite(t, filepath.Join(cronDir, "fixture"), strings.Join([]string{
		"# fixture crontab",
		"CRON_SECRET=shhh-do-not-read-me",
		"0 3 * * * root " + filepath.Join(cronTarget, "run.sh"),
		"",
	}, "\n"))

	pm2Dump := filepath.Join(t.TempDir(), "dump.pm2")
	mustWrite(t, pm2Dump, fmt.Sprintf(
		`[{"name":"web","pm2_env":{"pm_cwd":%q,"pm_exec_path":%q}}]`,
		pm2Target, filepath.Join(pm2Target, "index.js")))

	opts := fixtureOptions(root)
	opts.Services = true
	opts.ServiceSources = ServiceSources{
		SystemdDirs: []string{systemdDir, filepath.Join(systemdDir, "missing")},
		CronPaths:   []string{cronDir},
		PM2Dumps:    []string{pm2Dump},
	}

	result := run(t, opts)
	for _, path := range []string{service, cronTarget, pm2Target} {
		entry := entryFor(t, result, path)
		if !hasProtection(entry, core.ProtectServiceReference) {
			t.Errorf("%s is referenced by a service but not protected: %+v", path, entry.Protections)
		}
	}
	if hasProtection(entryFor(t, result, unrelated), core.ProtectServiceReference) {
		t.Error("a non-service unit type produced a reference")
	}

	// Environment directives and crontab assignments must never be read.
	assertNoSecretRecorded(t, result, "shhh-do-not-read-me")

	report := reportFor(t, result, CollectorServices)
	if report.Status != core.CollectorRan {
		t.Errorf("services report = %+v, want a clean run (a missing directory is not a failure)", report)
	}
	if report.Visited != 3 {
		t.Errorf("visited = %d, want the unit, cron file, and pm2 dump", report.Visited)
	}
}

// #348 (dev2306 2026-12-21): Exec* lines recorded only the program, so
// "python3 /root/app/run.py" protected the interpreter and not the script.
// Every absolute path argument is a reference: plain arguments,
// --flag=/path values, words of a quoted shell command, and the program
// after systemd's prefixes.
func TestSystemdExecArgumentsAreReferences(t *testing.T) {
	workspace := t.TempDir()
	script := filepath.Join(mustMkdir(t, filepath.Join(workspace, "script")), "run.py")
	config := filepath.Join(mustMkdir(t, filepath.Join(workspace, "config")), "app.toml")
	shellDir := mustMkdir(t, filepath.Join(workspace, "shell"))
	program := filepath.Join(mustMkdir(t, filepath.Join(workspace, "bin")), "tool")
	stop := filepath.Join(mustMkdir(t, filepath.Join(workspace, "stop")), "stop.sh")
	// #352 post-merge review: continuation lines, NAME=/path and -f/path.
	contScript := filepath.Join(mustMkdir(t, filepath.Join(workspace, "cont")), "main.py")
	contConfig := filepath.Join(mustMkdir(t, filepath.Join(workspace, "cont-config")), "c.toml")
	envLib := mustMkdir(t, filepath.Join(workspace, "lib"))
	shortOpt := filepath.Join(mustMkdir(t, filepath.Join(workspace, "short")), "stop.cfg")
	units := t.TempDir()
	mustWrite(t, filepath.Join(units, "app.service"), "[Service]\n"+
		"ExecStart=/usr/bin/python3 "+script+" --config="+config+"\n"+
		"ExecStartPre=/bin/bash -c 'cd "+shellDir+" && ./prepare'\n"+
		"ExecStartPost=-"+program+" --check\n"+
		"ExecStop=/bin/sh \""+stop+"\"\n")
	mustWrite(t, filepath.Join(units, "cont.service"), "[Service]\n"+
		"ExecStart=/usr/bin/python3 \\\n"+
		"    "+contScript+" \\\n"+
		"# a comment inside the continuation\n"+
		"    --config="+contConfig+"\n"+
		"ExecStartPost=/usr/bin/env PYTHONPATH="+envLib+" /usr/bin/python3 -m app\n"+
		"ExecStop=/usr/bin/java -jar /opt/app.jar -f"+shortOpt+"\n")
	opts := fixtureOptions(workspace)
	opts.Services = true
	opts.ServiceSources = ServiceSources{SystemdDirs: []string{units}}
	refs, report := gatherServiceReferences(context.Background(), &opts)
	if report.Status != core.CollectorRan {
		t.Fatalf("services report = %+v", report)
	}
	got := make(map[string]bool)
	for _, ref := range refs {
		got[ref.Path] = true
	}
	for _, want := range []string{script, config, shellDir, program, stop, contScript, contConfig, envLib, shortOpt} {
		if !got[want] {
			t.Errorf("Exec argument %s is not a reference: %+v", want, refs)
		}
	}
}

// Property, seeded: for 300 generated Exec* lines that mix plain, quoted,
// --flag=, colon-listed, %h and shell-command-wrapped absolute paths with
// relative words, escaped "%%", unknown specifiers and systemd prefixes,
// execPaths returns every absolute path placed in the line and nothing else,
// and reports exactly the paths an unknown specifier starts.
func TestExecPathsFindsEveryPlacedPath(t *testing.T) {
	rng := rand.New(rand.NewSource(348))
	segment := func() string {
		const letters = "abcdefghij-_.0123"
		b := make([]byte, 1+rng.Intn(8))
		for i := range b {
			b[i] = letters[rng.Intn(len(letters))]
		}
		return strings.Trim(string(b), ".")
	}
	absolute := func() string {
		parts := []string{""}
		for range 1 + rng.Intn(4) {
			s := segment()
			if s == "" {
				s = "x"
			}
			parts = append(parts, s)
		}
		return strings.Join(parts, "/")
	}
	for i := range 300 {
		var words, placed, unknown []string
		program := absolute()
		placed = append(placed, program)
		words = append(words, []string{"", "-", "@", "+", "!", ":", "-!"}[rng.Intn(7)]+program)
		for range rng.Intn(6) {
			switch rng.Intn(9) {
			case 0:
				p := absolute()
				placed = append(placed, p)
				words = append(words, p)
			case 1:
				p := absolute()
				placed = append(placed, p)
				words = append(words, "--"+segment()+"x="+p)
			case 2:
				p := absolute()
				placed = append(placed, p)
				words = append(words, "'"+p+"'")
			case 3:
				p := absolute()
				placed = append(placed, p)
				words = append(words, "-c", "'cd "+p+" && ./run'")
			case 4:
				words = append(words, "rel/"+segment(), "$HOME/"+segment(), "+%%F/%%T", "--f=%%Y/%%m", "%n", "%i/"+segment())
			case 5:
				p, q := absolute(), absolute()
				placed = append(placed, p+":"+q, p, q)
				words = append(words, []string{"-v ", "A=", "-X", ""}[rng.Intn(4)]+p+":"+q)
			case 6:
				p := absolute()
				placed = append(placed, "/home/u"+p)
				words = append(words, []string{"", "--x=", "-f"}[rng.Intn(3)]+"%h"+p)
			case 7:
				p := "%f" + absolute()
				unknown = append(unknown, p)
				words = append(words, []string{"", "--x=", "-f"}[rng.Intn(3)]+p)
			default:
				words = append(words, "--"+segment()+"x")
			}
		}
		line := strings.Join(words, " ")
		got, unresolved := execPaths(expandSpecifiers(line, unitSpecifiers("/home/u/.config/systemd/user")[0]))
		if !slices.Equal(unresolved, unknown) {
			t.Fatalf("case %d %q: unresolved %q, want %q", i, line, unresolved, unknown)
		}
		want := make(map[string]bool, len(placed))
		for _, p := range placed {
			want[filepath.Clean(p)] = true
		}
		found := make(map[string]bool, len(got))
		for _, p := range got {
			if !want[p] {
				t.Fatalf("case %d %q: result %q was not placed in the line (got %q)", i, line, p, got)
			}
			found[p] = true
		}
		for p := range want {
			if !found[p] {
				t.Fatalf("case %d %q: placed path %q missing from %q", i, line, p, got)
			}
		}
	}
}

// Specifiers and path lists in a unit protect what they name (#353, #356):
// fleet-tick.service on dev2306 runs in %h/deimos/adspower-fleet. A path
// that starts with a specifier of unknown value leaves the collector partial.
func TestSystemdUnitSpecifiersAndPathLists(t *testing.T) {
	gather := func(home, unit string) ([]Reference, core.CollectorReport) {
		units := mustMkdir(t, filepath.Join(home, ".config", "systemd", "user"))
		mustWrite(t, filepath.Join(units, "app.service"), "[Service]\n"+unit)
		opts := fixtureOptions(home)
		opts.Services = true
		opts.ServiceSources = ServiceSources{SystemdDirs: []string{units}}
		return gatherServiceReferences(context.Background(), &opts)
	}
	home := t.TempDir()
	refs, report := gather(home, "WorkingDirectory=%h/work\n"+
		"ExecStart=%h/venv/bin/python %C/app/run.py\n"+
		"ExecStartPre=/usr/bin/env PYTHONPATH=/opt/a:"+home+"/lib /bin/date +%%F/%%T\n"+
		"ExecStop=/usr/bin/tool "+home+"/releases/%i/stop --url=http://host/x\n")
	if report.Status != core.CollectorRan || report.Unknowns != 0 {
		t.Fatalf("resolvable specifiers left the collector unproven: %+v", report)
	}
	got := make(map[string]bool)
	for _, ref := range refs {
		got[ref.Path] = true
	}
	for _, want := range []string{"/work", "/venv/bin/python", "/.cache/app/run.py", "/lib", "/releases/%i/stop"} {
		if !got[home+want] {
			t.Errorf("%s is not a reference: %+v", home+want, refs)
		}
	}
	if got["/host/x"] {
		t.Errorf("a URL's host became a path: %+v", refs)
	}
	// Valid units that must not leave the collector partial (#357 review):
	// the runtime directory, and names that never start an absolute path.
	home = t.TempDir()
	refs, report = gather(home, "ExecStart=/usr/bin/podman run --cidfile=%t/%n.ctr-id -v %p:/var/lib/data -t %i/topic %S/app -listen %I:443 :%I %I/x\n"+
		"ExecStop=/bin/rm -f %t/%n.ctr-id\n")
	if report.Status != core.CollectorRan || report.Unknowns != 0 {
		t.Errorf("ordinary user unit left the collector unproven: %+v", report)
	}
	got = make(map[string]bool)
	for _, ref := range refs {
		got[ref.Path] = true
	}
	// %S before and since systemd 254.
	for _, want := range []string{"/var/lib/data", home + "/.config/app", home + "/.local/state/app"} {
		if !got[want] {
			t.Errorf("%s is not a reference: %+v", want, refs)
		}
	}
	for _, unit := range []string{"ExecStart=%f/run\n", "WorkingDirectory=-%f/run\n", "ExecStart=/bin/x -v %f/a:/b\n", "ExecStart=/bin/x -v %f:/data\n", "WorkingDirectory=%f\n"} {
		if _, report := gather(t.TempDir(), unit); report.Status != core.CollectorPartial || report.Unknowns != 1 {
			t.Errorf("%q: a path of unknown start was dropped: %+v", unit, report)
		}
	}
}

// A bare colon-separated list that also contains "=" (such as %I:/srv/ws/k=v
// or vol:/srv/ws:mode=ro) must keep its absolute entries and unresolved
// specifiers before "=" as well as anything after "=" (#369).
func TestExecPathsColonListWithEquals(t *testing.T) {
	spec := unitSpecifiers("/home/u/.config/systemd/user")[0]
	for _, tc := range []struct {
		name        string
		line        string
		wantPaths   []string
		wantUnknown []string
	}{
		{
			name:      "percent-I list with equals in path",
			line:      "/usr/bin/app %I:/srv/ws/k=v",
			wantPaths: []string{"/usr/bin/app", "/srv/ws/k=v"},
		},
		{
			name:      "percent-i list with equals in path",
			line:      "/usr/bin/app %i:/srv/ws/a=b",
			wantPaths: []string{"/usr/bin/app", "/srv/ws/a=b"},
		},
		{
			name:      "plain name list with option equals",
			line:      "/usr/bin/podman run -v vol:/srv/ws:mode=ro",
			wantPaths: []string{"/usr/bin/podman", "/srv/ws"},
		},
		{
			name:      "entries both before and after equals",
			line:      "/usr/bin/app %I:/srv/ws:k=/srv/other",
			wantPaths: []string{"/usr/bin/app", "/srv/ws", "/srv/other"},
		},
		{
			name:        "unresolved specifier before equals",
			line:        "/usr/bin/app %I:%f/sub:k=v",
			wantPaths:   []string{"/usr/bin/app"},
			wantUnknown: []string{"%f/sub"},
		},
		{
			name:      "valid URL assignment and non-path percent-I stay clean",
			line:      "/usr/bin/app URL=http://host/x -listen %I:443 PYTHONPATH=/opt/a:/opt/b",
			wantPaths: []string{"/usr/bin/app", "/opt/a:/opt/b", "/opt/a", "/opt/b"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotPaths, gotUnknown := execPaths(expandSpecifiers(tc.line, spec))
			for _, want := range tc.wantPaths {
				if !slices.Contains(gotPaths, want) {
					t.Errorf("paths = %q, missing %q", gotPaths, want)
				}
			}
			for _, got := range gotPaths {
				if !slices.Contains(tc.wantPaths, got) {
					t.Errorf("paths = %q, unexpected %q", gotPaths, got)
				}
			}
			if !slices.Equal(gotUnknown, tc.wantUnknown) {
				t.Errorf("unresolved = %q, want %q", gotUnknown, tc.wantUnknown)
			}
		})
	}
}

func TestSystemdAliasesReuseProvenUnitWithoutPartial(t *testing.T) {
	workspace := t.TempDir()
	service := mustMkdir(t, filepath.Join(workspace, "service"))
	units := t.TempDir()
	system := t.TempDir()
	canonical := filepath.Join(system, "canonical.service")
	mustWrite(t, canonical, "WorkingDirectory="+service+"\n")
	if err := os.Symlink("canonical.service", filepath.Join(system, "same-dir.service")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(canonical, filepath.Join(units, "cross-root.service")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", filepath.Join(units, "masked.service")); err != nil {
		t.Fatal(err)
	}
	opts := fixtureOptions(workspace)
	opts.Services = true
	opts.ServiceSources = ServiceSources{SystemdDirs: []string{units, system}}
	refs, report := gatherServiceReferences(context.Background(), &opts)
	if report.Status != core.CollectorRan || report.Unknowns != 0 {
		t.Fatalf("ordinary aliases treated as unknown: %+v", report)
	}
	if len(refs) != 1 || refs[0].Path != service {
		t.Fatalf("alias duplicated or dropped the canonical reference: %+v", refs)
	}
}

// hetzner2 2026-12-14: dracut links its units into the system directory as
// ../../dracut/modules.d/<module>/<unit>.service. With the module directory
// configured, the alias is proven like any other; the link's directory is
// resolved for real, as the kernel resolves it, even when configured
// through a symlink.
func TestSystemdRelativeAliasIntoAnotherConfiguredDirectory(t *testing.T) {
	workspace := t.TempDir()
	service := mustMkdir(t, filepath.Join(workspace, "service"))
	usr := t.TempDir()
	system := mustMkdir(t, filepath.Join(usr, "lib", "systemd", "system"))
	module := mustMkdir(t, filepath.Join(usr, "lib", "dracut", "modules.d", "77dracut-systemd"))
	mustWrite(t, filepath.Join(module, "dracut-mount.service"), "WorkingDirectory="+service+"\n")
	if err := os.Symlink("../../dracut/modules.d/77dracut-systemd/dracut-mount.service", filepath.Join(system, "dracut-mount.service")); err != nil {
		t.Fatal(err)
	}
	// /lib -> usr/lib, as on merged-/usr systems.
	lib := filepath.Join(t.TempDir(), "lib")
	if err := os.Symlink(filepath.Join(usr, "lib"), lib); err != nil {
		t.Fatal(err)
	}
	for name, dirs := range map[string][]string{
		"real":      {system, module},
		"symlinked": {filepath.Join(lib, "systemd", "system"), module},
	} {
		opts := fixtureOptions(workspace)
		opts.Services = true
		opts.ServiceSources = ServiceSources{SystemdDirs: dirs}
		refs, report := gatherServiceReferences(context.Background(), &opts)
		if report.Status != core.CollectorRan || report.Unknowns != 0 || len(refs) != 1 || refs[0].Path != service {
			t.Fatalf("%s: relative alias into a configured directory not proven: report=%+v refs=%+v", name, report, refs)
		}
	}
}

// A target that reaches a configured directory through a symlinked
// component names the unit scanned there (#342 relative, #351 absolute): it
// is proven, and its references are not recorded a second time.
func TestSystemdAliasThroughSymlinkedDirectoryIsTheScannedUnit(t *testing.T) {
	workspace := t.TempDir()
	service := mustMkdir(t, filepath.Join(workspace, "service"))
	base := t.TempDir()
	system := mustMkdir(t, filepath.Join(base, "system"))
	module := mustMkdir(t, filepath.Join(base, "module"))
	mustWrite(t, filepath.Join(module, "real.service"), "[Service]\nWorkingDirectory="+service+"\n")
	if err := os.Symlink(module, filepath.Join(base, "via")); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"../via/real.service", filepath.Join(base, "via", "real.service")} {
		link := filepath.Join(system, "alias.service")
		_ = os.Remove(link)
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		opts := fixtureOptions(workspace)
		opts.Services = true
		opts.ServiceSources = ServiceSources{SystemdDirs: []string{system, module}}
		refs, report := gatherServiceReferences(context.Background(), &opts)
		if report.Status != core.CollectorRan || report.Unknowns != 0 || len(refs) != 1 {
			t.Errorf("%s: report=%+v refs=%+v", target, report, refs)
		}
	}
}

// dev2306 2026-12-21: units installed with `systemctl link` are symlinks in
// a configured directory to a unit file elsewhere (ordstudio-pixel's state
// folders). systemd runs that file, so it is read as the unit: its
// references protect their paths, and the collector runs clean instead of
// making every release on the host unproven.
func TestSystemdLinkedUnitIsReadAsTheUnit(t *testing.T) {
	workspace := t.TempDir()
	service := mustMkdir(t, filepath.Join(workspace, "service"))
	units := t.TempDir()
	outside := t.TempDir()
	mustWrite(t, filepath.Join(outside, "linked.service"), "[Service]\nWorkingDirectory="+service+"\n")
	if err := os.Symlink(filepath.Join(outside, "linked.service"), filepath.Join(units, "linked.service")); err != nil {
		t.Fatal(err)
	}
	opts := fixtureOptions(workspace)
	opts.Services = true
	opts.ServiceSources = ServiceSources{SystemdDirs: []string{units}}
	refs, report := gatherServiceReferences(context.Background(), &opts)
	if report.Status != core.CollectorRan || report.Unknowns != 0 {
		t.Fatalf("linked unit left the collector unproven: %+v", report)
	}
	if len(refs) != 1 || refs[0].Path != service {
		t.Fatalf("linked unit's WorkingDirectory was not its one reference: %+v", refs)
	}
}

// %Y and %y of a linked unit name the folder and path of the real file, as
// systemd resolves them (#362 review), not the folder that holds the link.
// The home of a directory shared by all users is unknown, never janitor's.
func TestSystemdFragmentAndSharedHomeSpecifiers(t *testing.T) {
	workspace := t.TempDir()
	checkout := mustMkdir(t, filepath.Join(workspace, "checkout"))
	mustWrite(t, filepath.Join(checkout, "app.service"), "[Service]\nWorkingDirectory=%Y\nExecStart=%Y/run.sh %y\n")
	via := filepath.Join(t.TempDir(), "via")
	if err := os.Symlink(checkout, via); err != nil {
		t.Fatal(err)
	}
	units := t.TempDir()
	if err := os.Symlink(filepath.Join(via, "app.service"), filepath.Join(units, "renamed.service")); err != nil {
		t.Fatal(err)
	}
	gather := func(dir string) ([]string, core.CollectorReport) {
		opts := fixtureOptions(workspace)
		opts.Services = true
		opts.ServiceSources = ServiceSources{SystemdDirs: []string{dir}}
		refs, report := gatherServiceReferences(context.Background(), &opts)
		var paths []string
		for _, ref := range refs {
			paths = append(paths, ref.Path)
		}
		return paths, report
	}
	want := []string{checkout, checkout + "/run.sh", checkout + "/app.service"}
	if got, report := gather(units); report.Unknowns != 0 || !slices.Equal(got, want) {
		t.Errorf("linked unit: got %q, want %q (%+v)", got, want, report)
	}
	shared := mustMkdir(t, filepath.Join(t.TempDir(), "systemd", "user"))
	mustWrite(t, filepath.Join(shared, "app.service"), "[Service]\nExecStart=%h/ws/run --pid=%t/x\n")
	if got, report := gather(shared); report.Unknowns != 1 || len(got) != 1 {
		t.Errorf("shared user unit: %%h must stay unknown: %q %+v", got, report)
	}
}

func TestSystemdAliasesFailClosedWhenTargetUnproven(t *testing.T) {
	for _, tc := range []struct {
		name  string
		build func(t *testing.T, units, outside string)
	}{
		{"broken", func(t *testing.T, units, _ string) {
			t.Helper()
			if err := os.Symlink("missing.service", filepath.Join(units, "alias.service")); err != nil {
				t.Fatal(err)
			}
		}},
		{"linked to a missing file", func(t *testing.T, units, outside string) {
			t.Helper()
			if err := os.Symlink(filepath.Join(outside, "missing.service"), filepath.Join(units, "alias.service")); err != nil {
				t.Fatal(err)
			}
		}},
		{"linked to a symlink", func(t *testing.T, units, outside string) {
			t.Helper()
			if err := os.Symlink("unscanned.service", filepath.Join(outside, "hop.service")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(outside, "hop.service"), filepath.Join(units, "alias.service")); err != nil {
				t.Fatal(err)
			}
		}},
		{"linked to an oversized file", func(t *testing.T, units, outside string) {
			t.Helper()
			mustWrite(t, filepath.Join(outside, "large.service"), strings.Repeat("x", maxUnitFileBytes+1))
			if err := os.Symlink(filepath.Join(outside, "large.service"), filepath.Join(units, "alias.service")); err != nil {
				t.Fatal(err)
			}
		}},
		{"relative escape", func(t *testing.T, units, _ string) {
			t.Helper()
			if err := os.Symlink("../outside.service", filepath.Join(units, "alias.service")); err != nil {
				t.Fatal(err)
			}
		}},
		{"relative into an unconfigured directory", func(t *testing.T, units, _ string) {
			t.Helper()
			module := mustMkdir(t, filepath.Join(units, "module"))
			mustWrite(t, filepath.Join(module, "unit.service"), "[Service]\n")
			if err := os.Symlink("module/unit.service", filepath.Join(units, "alias.service")); err != nil {
				t.Fatal(err)
			}
		}},
		{"loop", func(t *testing.T, units, _ string) {
			t.Helper()
			if err := os.Symlink("other.service", filepath.Join(units, "alias.service")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("alias.service", filepath.Join(units, "other.service")); err != nil {
				t.Fatal(err)
			}
		}},
		{"unscanned", func(t *testing.T, units, _ string) {
			t.Helper()
			mustWrite(t, filepath.Join(units, "large.service"), strings.Repeat("x", maxUnitFileBytes+1))
			if err := os.Symlink("large.service", filepath.Join(units, "alias.service")); err != nil {
				t.Fatal(err)
			}
		}},
		{"external device", func(t *testing.T, units, _ string) {
			t.Helper()
			if err := os.Symlink("/dev/zero", filepath.Join(units, "alias.service")); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			workspace := t.TempDir()
			units := t.TempDir()
			outside := t.TempDir()
			mustWrite(t, filepath.Join(outside, "unscanned.service"), "WorkingDirectory="+workspace+"\n")
			tc.build(t, units, outside)
			opts := fixtureOptions(workspace)
			opts.Services = true
			opts.ServiceSources = ServiceSources{SystemdDirs: []string{units}}
			refs, report := gatherServiceReferences(context.Background(), &opts)
			if report.Status != core.CollectorPartial || report.Unknowns == 0 || len(refs) != 0 {
				t.Fatalf("unproven alias was trusted: report=%+v refs=%+v", report, refs)
			}
		})
	}
}

func TestSystemdAliasChangedAfterListingIsUnknown(t *testing.T) {
	units := t.TempDir()
	canonical := filepath.Join(units, "canonical.service")
	mustWrite(t, canonical, "[Service]\n")
	link := filepath.Join(units, "alias.service")
	if err := os.Symlink("canonical.service", link); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(units)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	initial, err := root.Lstat("alias.service")
	if err != nil {
		t.Fatal(err)
	}
	target, err := root.Lstat("canonical.service")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/zero", link); err != nil {
		t.Fatal(err)
	}
	alias := unitLocation{directory: 0, name: "alias.service"}
	regular := unitLocation{directory: 0, name: "canonical.service"}
	err = proveSystemdAlias(alias, []systemdDirectory{{path: units, root: root}},
		map[unitLocation]os.FileInfo{regular: target}, map[unitLocation]os.FileInfo{alias: initial})
	if err == nil {
		t.Fatal("changed alias was proven from its stale listing")
	}
}

func TestServiceCollectorSkippedWithoutSources(t *testing.T) {
	root := t.TempDir()
	mustMkdir(t, filepath.Join(root, "project"))

	opts := fixtureOptions(root)
	opts.Services = true
	report := reportFor(t, run(t, opts), CollectorServices)
	if report.Status != core.CollectorSkipped || report.Detail == "" {
		t.Errorf("services report = %+v, want skipped with a reason", report)
	}
}

func TestUnreadablePM2DumpIsUnknownNotEmpty(t *testing.T) {
	root := t.TempDir()
	mustMkdir(t, filepath.Join(root, "web"))
	dump := mustWrite(t, filepath.Join(t.TempDir(), "dump.pm2"), "{not json")

	opts := fixtureOptions(root)
	opts.Services = true
	opts.ServiceSources = ServiceSources{PM2Dumps: []string{dump}}

	report := reportFor(t, run(t, opts), CollectorServices)
	if report.Status != core.CollectorPartial || report.Unknowns != 1 {
		t.Errorf("services report = %+v, want partial with one unknown", report)
	}
}

func TestCronEnvironmentAssignmentsAreNotTreatedAsPaths(t *testing.T) {
	refs := cronReferences("/etc/cron.d/fixture", strings.Join([]string{
		"MAILTO=/root/mail",
		"PATH=/usr/bin:/bin",
		"# comment /commented/path",
		"*/5 * * * * root /srv/app/run.sh --flag",
		"",
	}, "\n"))
	if len(refs) != 1 {
		t.Fatalf("references = %+v, want only the command path", refs)
	}
	if refs[0].Path != "/srv/app/run.sh" {
		t.Errorf("path = %q, want the cron command", refs[0].Path)
	}
}

func TestIsEnvName(t *testing.T) {
	cases := map[string]bool{
		"MAILTO": true, "PATH": true, "_private": true, "A1": true,
		"": false, "1BAD": false, "/usr/bin": false, "two words": false,
	}
	for token, want := range cases {
		if got := isEnvName(token); got != want {
			t.Errorf("isEnvName(%q) = %t, want %t", token, got, want)
		}
	}
}

func TestExecPathsSkipExecPrefixes(t *testing.T) {
	cases := map[string][]string{
		"-/usr/bin/env node app.js": {"/usr/bin/env"},
		"@/usr/bin/true arg":        {"/usr/bin/true"},
		"relative/cmd":              nil,
		"+!/opt/tool/run":           {"/opt/tool/run"},
	}
	for value, want := range cases {
		if got, _ := execPaths(value); !slices.Equal(got, want) {
			t.Errorf("execPaths(%q) = %q, want %q", value, got, want)
		}
	}
}

func TestProcessCollectorSkippedWhenProcfsMissing(t *testing.T) {
	root := t.TempDir()
	mustMkdir(t, filepath.Join(root, "project"))

	opts := fixtureOptions(root)
	opts.Processes = true
	opts.ProcRoot = filepath.Join(t.TempDir(), "absent")

	report := reportFor(t, run(t, opts), CollectorProcesses)
	if report.Status != core.CollectorSkipped {
		t.Errorf("report = %+v, want skipped when procfs is unavailable", report)
	}
}

// assertNoSecretRecorded fails when a sensitive value reached any evidence,
// protection, or report text.
func assertNoSecretRecorded(t *testing.T, result Result, secret string) {
	t.Helper()
	for _, entry := range result.Entries {
		for _, evidence := range entry.Evidence {
			if strings.Contains(evidence.Detail, secret) || strings.Contains(evidence.Signal, secret) {
				t.Errorf("%s evidence leaked a sensitive value: %+v", entry.Path, evidence)
			}
		}
		for _, protection := range entry.Protections {
			if strings.Contains(protection.Reason, secret) {
				t.Errorf("%s protection leaked a sensitive value: %+v", entry.Path, protection)
			}
		}
	}
	for _, report := range result.Reports {
		if strings.Contains(report.Detail, secret) {
			t.Errorf("collector %q leaked a sensitive value: %s", report.Name, report.Detail)
		}
	}
}

func TestAttachReferencesIgnoresRelativePaths(t *testing.T) {
	entries := []core.Entry{{Path: "/repos/app"}}
	matched := attachReferences(entries, []Reference{
		{Path: "relative/path", Source: core.SourceProcess, Protection: core.ProtectActiveProcess, Signal: "process_cwd"},
	}, time.Now())
	if matched != 0 || len(entries[0].Protections) != 0 {
		t.Errorf("relative reference was attached: matched=%d protections=%+v", matched, entries[0].Protections)
	}
}

// A truncated service directory hides definitions, and a hidden definition
// may be the only thing protecting a workspace path. The bound must surface
// as an unknown, never as a clean listing.
func TestServiceDirectoryBoundsAreReportedAsUnknown(t *testing.T) {
	root := t.TempDir()
	mustMkdir(t, filepath.Join(root, "service"))

	systemdDir := t.TempDir()
	for _, name := range []string{"a.service", "b.service", "c.service"} {
		mustWrite(t, filepath.Join(systemdDir, name), "[Service]\nWorkingDirectory=/srv/"+name+"\n")
	}
	cronDir := t.TempDir()
	for _, name := range []string{"one", "two", "three"} {
		mustWrite(t, filepath.Join(cronDir, name), "0 * * * * root /srv/"+name+"/run.sh\n")
	}

	opts := fixtureOptions(root)
	opts.Services = true
	opts.Limits.MaxDirEntries = 1
	opts.ServiceSources = ServiceSources{SystemdDirs: []string{systemdDir}, CronPaths: []string{cronDir}}

	report := reportFor(t, run(t, opts), CollectorServices)
	if report.Status != core.CollectorPartial {
		t.Fatalf("services report = %+v, want partial once a listing is truncated", report)
	}
	if report.Unknowns < 2 {
		t.Errorf("unknowns = %d, want both truncated directories counted", report.Unknowns)
	}
	if !strings.Contains(report.Detail, "truncated") {
		t.Errorf("detail = %q, want it to name the truncation", report.Detail)
	}
}

// A definition path that is not a regular file — a FIFO, for instance —
// would block an ordinary read forever. It must be refused and reported.
func TestServiceCollectorRefusesNonRegularDefinitionFiles(t *testing.T) {
	if _, err := exec.LookPath("mkfifo"); err != nil {
		t.Skipf("mkfifo is unavailable: %v", err)
	}
	root := t.TempDir()
	mustMkdir(t, filepath.Join(root, "service"))
	fifo := filepath.Join(t.TempDir(), "dump.pm2")
	if out, err := exec.Command("mkfifo", fifo).CombinedOutput(); err != nil {
		t.Skipf("cannot create a fifo: %v (%s)", err, out)
	}

	opts := fixtureOptions(root)
	opts.Services = true
	opts.Limits.CommandTimeout = 2 * time.Second
	opts.ServiceSources = ServiceSources{PM2Dumps: []string{fifo}}

	done := make(chan Result, 1)
	go func() {
		result, err := Run(context.Background(), opts)
		if err != nil {
			t.Errorf("Run: %v", err)
		}
		done <- result
	}()
	select {
	case result := <-done:
		report := reportFor(t, result, CollectorServices)
		if report.Status != core.CollectorPartial || report.Unknowns == 0 {
			t.Errorf("services report = %+v, want partial with an unknown", report)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the service collector blocked on a fifo")
	}
}

// stallingAgents ignores cancellation, as third-party code may.
type stallingAgents struct{ release chan struct{} }

func (stallingAgents) Name() string { return "stalling" }

func (s stallingAgents) ActiveDirectories(context.Context) ([]AgentRef, error) {
	<-s.release
	return nil, nil
}

// The advertised command timeout must hold even when an adapter ignores the
// context it was given.
func TestAgentSourceIgnoringCancellationIsStillBounded(t *testing.T) {
	root := t.TempDir()
	mustMkdir(t, filepath.Join(root, "worktree"))
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })

	opts := fixtureOptions(root)
	opts.Limits.CommandTimeout = 150 * time.Millisecond
	opts.AgentSources = []AgentSource{stallingAgents{release: release}}

	start := time.Now()
	result := run(t, opts)
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("scan took %s: the adapter timeout did not bound the call", elapsed)
	}
	report := reportFor(t, result, CollectorAgents)
	if report.Status != core.CollectorPartial || report.Unknowns == 0 {
		t.Errorf("agents report = %+v, want partial with an unknown", report)
	}
	if !strings.Contains(report.Detail, "timeout") {
		t.Errorf("detail = %q, want it to name the timeout", report.Detail)
	}
}

// blockingSource simulates a collector stuck in a syscall no cancellation
// interrupts: it ignores its context entirely.
type blockingSource struct{ release chan struct{} }

func (blockingSource) Name() string { return "blocking" }

func (b blockingSource) ActiveDirectories(context.Context) ([]AgentRef, error) {
	<-b.release
	return nil, nil
}

// The command timeout is a wall-clock guarantee, enforced by the caller. A
// collector wedged in an uninterruptible operation must not extend the scan.
func TestRunBoundedStopsAtTheCommandTimeout(t *testing.T) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })

	opts := fixtureOptions(t.TempDir())
	opts.Limits.CommandTimeout = 120 * time.Millisecond

	blocked := func(ctx context.Context, _ *Options) ([]Reference, core.CollectorReport) {
		<-release
		return nil, core.CollectorReport{Name: CollectorProcesses, Status: core.CollectorRan}
	}

	start := time.Now()
	refs, report := runBounded(context.Background(), &opts, CollectorProcesses, blocked)
	elapsed := time.Since(start)

	if elapsed > 5*time.Second {
		t.Fatalf("runBounded took %s: the deadline was not enforced by the caller", elapsed)
	}
	if len(refs) != 0 {
		t.Errorf("refs = %+v, want none from a collector that never answered", refs)
	}
	if report.Name != CollectorProcesses {
		t.Errorf("report name = %q, want the collector that overran", report.Name)
	}
	if report.Status != core.CollectorPartial || report.Unknowns != 1 {
		t.Errorf("report = %+v, want partial with one unknown", report)
	}
	if !strings.Contains(report.Detail, "command timeout") {
		t.Errorf("detail = %q, want it to name the timeout", report.Detail)
	}
}

// The same guarantee must hold through a full scan, for a collector wedged
// in an ordinary blocking syscall rather than in cooperative code. A fifo
// standing in for a stalled procfs read is the reproducible version of
// "an OS operation that never returns".
func TestScanFinishesWhenAReferenceCollectorWedges(t *testing.T) {
	if _, err := exec.LookPath("mkfifo"); err != nil {
		t.Skipf("mkfifo is unavailable: %v", err)
	}
	root := t.TempDir()
	mustMkdir(t, filepath.Join(root, "project"))

	procRoot := t.TempDir()
	pidDir := mustMkdir(t, filepath.Join(procRoot, "99"))
	mustSymlink(t, root, filepath.Join(pidDir, "cwd"))
	if out, err := exec.Command("mkfifo", filepath.Join(pidDir, "comm")).CombinedOutput(); err != nil {
		t.Skipf("cannot create a fifo: %v (%s)", err, out)
	}

	opts := fixtureOptions(root)
	opts.Limits.CommandTimeout = 120 * time.Millisecond
	opts.Processes = true
	opts.ProcRoot = procRoot

	start := time.Now()
	result := run(t, opts)
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("scan took %s despite a %s command timeout", elapsed, opts.Limits.CommandTimeout)
	}
	report := reportFor(t, result, CollectorProcesses)
	if report.Status != core.CollectorPartial || report.Unknowns == 0 {
		t.Errorf("processes report = %+v, want partial with an unknown", report)
	}
	if !strings.Contains(report.Detail, "timeout") {
		t.Errorf("detail = %q, want it to name the timeout", report.Detail)
	}
	if len(result.Entries) == 0 {
		t.Error("the scan must still return the entries it did observe")
	}
}
