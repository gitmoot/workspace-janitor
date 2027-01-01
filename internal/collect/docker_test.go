package collect

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gitmoot/workspace-janitor/internal/core"
	"github.com/gitmoot/workspace-janitor/internal/noentry"
)

// fakeDockerSocket serves handler as the Docker Engine API on a unix socket
// and returns the socket path. The directory is short so the path stays
// within the unix socket length limit.
func fakeDockerSocket(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "docker")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "docker.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	_ = server.Listener.Close()
	server.Listener = listener
	server.Start()
	t.Cleanup(server.Close)
	return socket
}

func dockerOptions(socket string) *Options {
	return &Options{Services: true, Limits: Limits{CommandTimeout: 10 * time.Second},
		ServiceSources: ServiceSources{DockerSocket: socket}}
}

func TestDockerContainersAreServiceReferences(t *testing.T) {
	// Review of #279: the fixture paths live under a directory the test
	// controls, since the collector resolves them on disk.
	base := dockerFixtureDir(t)
	// Review 3 of #282: the listing is marshalled, so a fixture path that
	// needs escaping (a quote in TMPDIR) stays valid JSON.
	type mount struct{ Type, Source string }
	type container struct {
		ID     string `json:"Id"`
		Names  []string
		State  string
		Labels map[string]string
		Mounts []mount
	}
	raw, err := json.Marshal([]container{
		{ID: "aaaa", Names: []string{"/martian_admin_db"}, State: "running",
			Labels: map[string]string{
				composeWorkingDirLabel:  base + "/martian-admin/",
				composeConfigFilesLabel: base + "/martian-admin/compose.yml," + base + "/shared/compose.override.yml",
				composeEnvFileLabel:     base + "/martian-admin/.env",
			},
			Mounts: []mount{{"bind", base + "/data/db"}, {"volume", base + "/docker/volumes/x/_data"}}},
		{ID: "bbbb", Names: []string{"/martian_admin_web"}, State: "exited",
			Labels: map[string]string{composeWorkingDirLabel: base + "/releases/6871c29"},
			Mounts: []mount{{"bind", "/"}}},
		{ID: "cccc", Names: []string{"/plain"}, State: "created", Labels: map[string]string{},
			Mounts: []mount{{"bind", base + "/plain"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	listing := string(raw)
	var mu sync.Mutex
	var asked []string
	socket := fakeDockerSocket(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked = append(asked, r.Method+" "+r.URL.RequestURI())
		mu.Unlock()
		_, _ = w.Write([]byte(listing))
	})
	refs, report := gatherServiceReferences(context.Background(), dockerOptions(socket))
	if report.Status != core.CollectorRan || report.Unknowns != 0 {
		t.Fatalf("report = %+v", report)
	}
	if report.Visited != 3 {
		t.Fatalf("visited = %d, want every container counted", report.Visited)
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(asked, []string{"GET /containers/json?all=1"}) {
		t.Fatalf("requests = %v", asked)
	}
	got := map[string]Reference{}
	for _, ref := range refs {
		if ref.Source != core.SourceService || ref.Protection != core.ProtectServiceReference {
			t.Errorf("reference %+v is not a blocking service reference", ref)
		}
		got[ref.Path] = ref
	}
	for path, want := range map[string]struct {
		signal, detail string
		subtree        bool
	}{
		base + "/martian-admin":               {"docker_compose_working_dir", "docker container martian_admin_db (running) compose working_dir", false},
		base + "/martian-admin/compose.yml":   {"docker_compose_file", "docker container martian_admin_db (running) compose config file", false},
		base + "/shared/compose.override.yml": {"docker_compose_file", "docker container martian_admin_db (running) compose config file", false},
		base + "/martian-admin/.env":          {"docker_compose_env_file", "docker container martian_admin_db (running) compose environment file", false},
		base + "/data/db":                     {"docker_bind_mount", "docker container martian_admin_db (running) bind mount", true},
		base + "/releases/6871c29":            {"docker_compose_working_dir", "docker container martian_admin_web (exited) compose working_dir", false},
		"/":                                   {"docker_bind_mount", "docker container martian_admin_web (exited) bind mount", true},
		base + "/plain":                       {"docker_bind_mount", "docker container plain (created) bind mount", true},
	} {
		ref, ok := got[path]
		if !ok {
			t.Errorf("%s not referenced: %+v", path, refs)
			continue
		}
		if ref.Signal != want.signal || ref.Detail != want.detail || ref.Subtree != want.subtree {
			t.Errorf("%s = %s %q subtree=%t, want %s %q subtree=%t", path, ref.Signal, ref.Detail, ref.Subtree, want.signal, want.detail, want.subtree)
		}
	}
	if len(got) != 8 {
		t.Errorf("unexpected references (volume paths must be skipped): %+v", refs)
	}
}

func TestDockerMissingSocketMeansNoDocker(t *testing.T) {
	refs, report := gatherServiceReferences(context.Background(), dockerOptions(filepath.Join(t.TempDir(), "docker.sock")))
	if report.Status != core.CollectorRan || report.Unknowns != 0 || len(refs) != 0 {
		t.Fatalf("missing socket: refs=%+v report=%+v", refs, report)
	}
	if !strings.Contains(report.Detail, "no Docker socket") {
		t.Errorf("detail = %q", report.Detail)
	}
}

func TestDockerUnreadableIsUnknown(t *testing.T) {
	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
		want    string
	}{
		{"server error", func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "boom", http.StatusInternalServerError)
		}, "500"},
		{"bad json", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`[{"Id": `))
		}, "could not parse"},
		{"oversize", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`[`))
			_, _ = w.Write([]byte(strings.Repeat(" ", maxDockerResponseBytes)))
			_, _ = w.Write([]byte(`]`))
		}, "byte bound"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			refs, report := gatherServiceReferences(context.Background(), dockerOptions(fakeDockerSocket(t, tc.handler)))
			if report.Status != core.CollectorPartial || report.Unknowns != 1 || len(refs) != 0 {
				t.Fatalf("refs=%+v report=%+v", refs, report)
			}
			if !strings.Contains(report.Detail, "could not list Docker containers") || !strings.Contains(report.Detail, tc.want) {
				t.Errorf("detail = %q, want it to name %q", report.Detail, tc.want)
			}
		})
	}
	t.Run("not a socket", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "docker.sock")
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, report := gatherServiceReferences(context.Background(), dockerOptions(file)); report.Status != core.CollectorPartial || report.Unknowns != 1 {
			t.Fatalf("report = %+v", report)
		}
	})
}

func TestDockerSocketAloneActivatesServices(t *testing.T) {
	_, report := gatherServiceReferences(context.Background(), dockerOptions(filepath.Join(t.TempDir(), "docker.sock")))
	if report.Status == core.CollectorSkipped {
		t.Fatalf("services skipped with a Docker socket configured: %+v", report)
	}
}

// dockerListing serves one running container "app" with these labels and
// bind mount sources.
func dockerListing(t *testing.T, labels map[string]string, binds ...string) http.HandlerFunc {
	t.Helper()
	mounts := []map[string]string{}
	for _, source := range binds {
		mounts = append(mounts, map[string]string{"Type": "bind", "Source": source})
	}
	body, err := json.Marshal([]map[string]any{{"Id": "dddd", "Names": []string{"/app"}, "State": "running", "Labels": labels, "Mounts": mounts}})
	if err != nil {
		t.Fatal(err)
	}
	return func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }
}

// dockerFixtureDir is a temporary directory spelled without symlinks.
func dockerFixtureDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func mkdirs(t *testing.T, dirs ...string) {
	t.Helper()
	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func findReference(refs []Reference, path, signal string) (Reference, bool) {
	for _, ref := range refs {
		if ref.Path == path && ref.Signal == signal {
			return ref, true
		}
	}
	return Reference{}, false
}

// Review of #275: everything under a bind mount's source is visible in the
// container, so a directory bind protects the entries beneath it.
func TestDockerBindMountProtectsItsSubtree(t *testing.T) {
	root := dockerFixtureDir(t)
	child := filepath.Join(root, "workspace")
	mkdirs(t, child)
	refs, report := gatherServiceReferences(context.Background(), dockerOptions(fakeDockerSocket(t, dockerListing(t, nil, root))))
	if report.Status != core.CollectorRan || report.Unknowns != 0 {
		t.Fatalf("report = %+v", report)
	}
	entries := []core.Entry{{Path: root}, {Path: child}, {Path: filepath.Dir(root)}}
	attachReferences(entries, refs, time.Now())
	for _, entry := range entries {
		if len(entry.Protections) == 0 || !entry.Protections[0].Blocking {
			t.Errorf("%s is not protected by the bind mount of %s: %+v", entry.Path, root, refs)
		}
	}
}

// Review of #275: a path Docker reports through a symlink protects the
// target as well; one whose symlinks cannot be resolved leaves the
// evidence incomplete.
func TestDockerSymlinkedPathsProtectTheTarget(t *testing.T) {
	base := dockerFixtureDir(t)
	release := filepath.Join(base, "releases", "abc")
	mkdirs(t, release)
	current := filepath.Join(base, "current")
	if err := os.Symlink(release, current); err != nil {
		t.Fatal(err)
	}
	labels := map[string]string{
		composeWorkingDirLabel:  current,
		composeConfigFilesLabel: filepath.Join(current, "compose.yml"),
		composeEnvFileLabel:     filepath.Join(current, ".env"),
	}
	refs, report := gatherServiceReferences(context.Background(),
		dockerOptions(fakeDockerSocket(t, dockerListing(t, labels, current, filepath.Join(current, "missing")))))
	if report.Status != core.CollectorRan || report.Unknowns != 0 {
		t.Fatalf("report = %+v", report)
	}
	for _, want := range []struct {
		lexical, resolved, signal string
		subtree                   bool
	}{
		{current, release, "docker_compose_working_dir", false},
		{filepath.Join(current, "compose.yml"), filepath.Join(release, "compose.yml"), "docker_compose_file", false},
		{filepath.Join(current, ".env"), filepath.Join(release, ".env"), "docker_compose_env_file", false},
		{current, release, "docker_bind_mount", true},
		{filepath.Join(current, "missing"), filepath.Join(release, "missing"), "docker_bind_mount", true},
	} {
		if ref, ok := findReference(refs, want.lexical, want.signal); !ok || ref.Subtree != want.subtree {
			t.Errorf("%s %s: lexical reference missing or wrong: %+v", want.signal, want.lexical, refs)
		}
		ref, ok := findReference(refs, want.resolved, want.signal)
		if !ok || ref.Subtree != want.subtree || !strings.HasSuffix(ref.Detail, " through "+want.lexical) {
			t.Errorf("%s %s: resolved reference %s missing or wrong: %+v", want.signal, want.lexical, want.resolved, refs)
		}
	}

	t.Run("unresolvable", func(t *testing.T) {
		loop := filepath.Join(base, "loop")
		if err := os.Symlink(loop, loop); err != nil {
			t.Fatal(err)
		}
		refs, report := gatherServiceReferences(context.Background(),
			dockerOptions(fakeDockerSocket(t, dockerListing(t, nil, filepath.Join(loop, "data")))))
		if report.Status != core.CollectorPartial || report.Unknowns != 1 || !strings.Contains(report.Detail, "could not resolve the bind mount") {
			t.Fatalf("report = %+v", report)
		}
		if _, ok := findReference(refs, filepath.Join(loop, "data"), "docker_bind_mount"); !ok {
			t.Errorf("the lexical reference is dropped: %+v", refs)
		}
	})
}

// Review of #275: whitespace around a Docker-reported path is part of it.
func TestDockerKeepsLiteralWhitespace(t *testing.T) {
	base := dockerFixtureDir(t)
	padded := filepath.Join(base, "dir ")
	mkdirs(t, padded, filepath.Join(base, "dir"))
	refs, report := gatherServiceReferences(context.Background(),
		dockerOptions(fakeDockerSocket(t, dockerListing(t, map[string]string{composeWorkingDirLabel: " " + base + "/"}, padded))))
	if report.Status != core.CollectorRan || report.Unknowns != 0 {
		t.Fatalf("report = %+v", report)
	}
	if len(refs) != 1 || refs[0].Path != padded {
		t.Fatalf("refs = %+v, want only the bind mount of %q (a working_dir with a leading space is not absolute)", refs, padded)
	}
}

// Review of #275: Compose joins config_files and environment_file with
// unescaped commas, so a comma inside a path is kept when the list can be
// resolved and an ambiguous or unresolvable label is incomplete evidence.
func TestDockerComposeLabelCommas(t *testing.T) {
	base := dockerFixtureDir(t)
	t.Run("comma inside a path", func(t *testing.T) {
		override := filepath.Join(base, "config,blue", "compose.yml")
		shared := filepath.Join(base, "shared.yml")
		labels := map[string]string{composeConfigFilesLabel: override + "," + shared, composeEnvFileLabel: filepath.Join(base, "a,b.env")}
		refs, report := gatherServiceReferences(context.Background(), dockerOptions(fakeDockerSocket(t, dockerListing(t, labels))))
		if report.Status != core.CollectorRan || report.Unknowns != 0 {
			t.Fatalf("report = %+v", report)
		}
		for _, want := range []struct{ path, signal string }{
			{override, "docker_compose_file"},
			{shared, "docker_compose_file"},
			{filepath.Join(base, "a,b.env"), "docker_compose_env_file"},
		} {
			if _, ok := findReference(refs, want.path, want.signal); !ok {
				t.Errorf("%s not referenced: %+v", want.path, refs)
			}
		}
		if len(refs) != 3 {
			t.Errorf("unexpected references: %+v", refs)
		}
	})
	mkdirs(t, filepath.Join(base, "a,"))
	for _, tc := range []struct{ name, label string }{
		{"ambiguous", filepath.Join(base, "a") + "," + filepath.Join(base, "b.yml")},
		{"relative", "compose.yml"},
		{"leading comma", "," + filepath.Join(base, "b.yml")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, report := gatherServiceReferences(context.Background(),
				dockerOptions(fakeDockerSocket(t, dockerListing(t, map[string]string{composeConfigFilesLabel: tc.label}))))
			if report.Status != core.CollectorPartial || report.Unknowns != 1 || !strings.Contains(report.Detail, composeConfigFilesLabel) {
				t.Fatalf("report = %+v", report)
			}
		})
	}
}

// Review of #275: only Docker's first answer counts; a redirect is not
// followed.
func TestDockerRedirectIsNotFollowed(t *testing.T) {
	var mu sync.Mutex
	var asked []string
	socket := fakeDockerSocket(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked = append(asked, r.URL.RequestURI())
		mu.Unlock()
		if r.URL.Path == "/containers/json" {
			http.Redirect(w, r, "/other", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte(`[]`))
	})
	_, report := gatherServiceReferences(context.Background(), dockerOptions(socket))
	if report.Status != core.CollectorPartial || report.Unknowns != 1 || !strings.Contains(report.Detail, "302") {
		t.Fatalf("report = %+v", report)
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(asked, []string{"/containers/json?all=1"}) {
		t.Errorf("requests = %v, want only the listing", asked)
	}
}

// Review of #275: the listing must be a JSON array; [] is the empty one.
func TestDockerListingMustBeAnArray(t *testing.T) {
	for body, complete := range map[string]bool{"null": false, " null\n": false, "[]": true} {
		_, report := gatherServiceReferences(context.Background(), dockerOptions(fakeDockerSocket(t,
			func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) })))
		if complete && (report.Status != core.CollectorRan || report.Unknowns != 0) {
			t.Errorf("%q: report = %+v, want complete", body, report)
		}
		if !complete && (report.Status != core.CollectorPartial || report.Unknowns != 1 || !strings.Contains(report.Detail, "not a JSON array")) {
			t.Errorf("%q: report = %+v, want unreadable", body, report)
		}
	}
}

// Review of #275: the request runs within the collector's context and adds
// no deadline of its own; the command timeout bounds the whole collector.
func TestDockerRequestUsesTheCollectorDeadline(t *testing.T) {
	socket := fakeDockerSocket(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`[]`)) })
	opts := dockerOptions(socket)
	opts.Limits.CommandTimeout = time.Nanosecond
	var report core.CollectorReport
	gatherDocker(context.Background(), opts, &report)
	if report.Unknowns != 0 {
		t.Fatalf("the request imposed its own deadline: %+v", report)
	}
	ctx, cancel := context.WithTimeout(context.Background(), -time.Second)
	defer cancel()
	report = core.CollectorReport{}
	gatherDocker(ctx, dockerOptions(socket), &report)
	if report.Unknowns != 1 {
		t.Fatalf("an expired collector deadline was ignored: %+v", report)
	}
}

// unprotected attaches refs to an entry at each path, as a scan does, and
// returns the paths no blocking protection reached.
func unprotected(refs []Reference, paths ...string) []string {
	entries := make([]core.Entry, len(paths))
	for i, path := range paths {
		entries[i].Path = path
	}
	attachReferences(entries, refs, time.Now())
	var missed []string
	for _, entry := range entries {
		if len(entry.Protections) == 0 || !entry.Protections[0].Blocking {
			missed = append(missed, entry.Path)
		}
	}
	return missed
}

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

// Review of #279: a bind of / exposes the whole host tree, so it protects
// every entry, whether Docker reports / itself or a symlink to it.
func TestDockerRootBindProtectsEveryEntry(t *testing.T) {
	base := dockerFixtureDir(t)
	workspace := filepath.Join(base, "workspace")
	mkdirs(t, workspace)
	host := filepath.Join(base, "host")
	symlink(t, "/", host)
	for name, source := range map[string]string{"literal": "/", "symlink": host} {
		t.Run(name, func(t *testing.T) {
			refs, report := gatherServiceReferences(context.Background(), dockerOptions(fakeDockerSocket(t, dockerListing(t, nil, source))))
			if report.Status != core.CollectorRan || report.Unknowns != 0 {
				t.Fatalf("report = %+v", report)
			}
			if ref, ok := findReference(refs, "/", "docker_bind_mount"); !ok || !ref.Subtree {
				t.Fatalf("no subtree reference on /: %+v", refs)
			}
			if missed := unprotected(refs, workspace, filepath.Join(workspace, "child"), base); len(missed) != 0 {
				t.Errorf("a bind of %s leaves %v unprotected: %+v", source, missed, refs)
			}
		})
	}
}

// Review of #279: entries are matched by spelling, so a Docker path that
// lies under the real location of a root configured through another
// symlink is protected as spelled under that root too.
func TestDockerPathsMatchRootsSpelledThroughAnotherAlias(t *testing.T) {
	base := dockerFixtureDir(t)
	work := filepath.Join(base, "real", "work")
	mkdirs(t, filepath.Join(work, "child"), filepath.Join(work, "other"))
	mountAlias := filepath.Join(base, "mount-alias")
	symlink(t, work, mountAlias)
	upperAlias := filepath.Join(base, "upper-alias")
	symlink(t, filepath.Join(base, "real"), upperAlias)
	inventoryAlias := filepath.Join(base, "inventory-alias")
	symlink(t, filepath.Join(base, "real"), inventoryAlias)
	root := filepath.Join(inventoryAlias, "work")
	gather := func(t *testing.T, labels map[string]string, binds ...string) []Reference {
		t.Helper()
		opts := dockerOptions(fakeDockerSocket(t, dockerListing(t, labels, binds...)))
		opts.ServiceSources.InventoryRoots = []string{root}
		refs, report := gatherServiceReferences(context.Background(), opts)
		if report.Status != core.CollectorRan || report.Unknowns != 0 {
			t.Fatalf("report = %+v", report)
		}
		return refs
	}
	t.Run("bind of the root", func(t *testing.T) {
		refs := gather(t, nil, mountAlias)
		if missed := unprotected(refs, filepath.Join(root, "child"), root); len(missed) != 0 {
			t.Errorf("%v unprotected: %+v", missed, refs)
		}
	})
	t.Run("bind above the root", func(t *testing.T) {
		refs := gather(t, nil, upperAlias)
		if missed := unprotected(refs, filepath.Join(root, "child")); len(missed) != 0 {
			t.Errorf("%v unprotected: %+v", missed, refs)
		}
	})
	t.Run("working_dir below the root", func(t *testing.T) {
		refs := gather(t, map[string]string{composeWorkingDirLabel: filepath.Join(mountAlias, "child")})
		if missed := unprotected(refs, filepath.Join(root, "child")); len(missed) != 0 {
			t.Errorf("%v unprotected: %+v", missed, refs)
		}
		if missed := unprotected(refs, filepath.Join(root, "other")); len(missed) != 1 {
			t.Errorf("a working_dir protects its sibling: %+v", refs)
		}
	})
	t.Run("unresolvable root", func(t *testing.T) {
		loop := filepath.Join(base, "loop")
		symlink(t, loop, loop)
		opts := dockerOptions(fakeDockerSocket(t, dockerListing(t, nil, mountAlias)))
		opts.ServiceSources.InventoryRoots = []string{filepath.Join(loop, "work")}
		_, report := gatherServiceReferences(context.Background(), opts)
		if report.Status != core.CollectorPartial || report.Unknowns != 1 || !strings.Contains(report.Detail, "could not resolve root") {
			t.Fatalf("report = %+v", report)
		}
	})
}

// Review of #279: a dangling symlink is followed to where it points, so a
// retired compose file inside an existing workspace still protects it; a
// target that cannot be established leaves the evidence incomplete.
func TestDockerDanglingSymlinkKeepsItsTarget(t *testing.T) {
	base := dockerFixtureDir(t)
	workspace := filepath.Join(base, "workspace")
	project := filepath.Join(base, "project")
	mkdirs(t, workspace, project)
	compose := filepath.Join(project, "compose.yml")
	symlink(t, filepath.Join(workspace, "retired", "compose.yml"), compose)
	env := filepath.Join(project, ".env")
	symlink(t, filepath.Join("..", "workspace", "retired", ".env"), env)
	labels := map[string]string{composeConfigFilesLabel: compose, composeEnvFileLabel: env}
	refs, report := gatherServiceReferences(context.Background(), dockerOptions(fakeDockerSocket(t, dockerListing(t, labels))))
	if report.Status != core.CollectorRan || report.Unknowns != 0 {
		t.Fatalf("report = %+v", report)
	}
	for _, want := range []struct{ target, signal, through string }{
		{filepath.Join(workspace, "retired", "compose.yml"), "docker_compose_file", compose},
		{filepath.Join(workspace, "retired", ".env"), "docker_compose_env_file", env},
	} {
		if ref, ok := findReference(refs, want.target, want.signal); !ok || !strings.HasSuffix(ref.Detail, " through "+want.through) {
			t.Errorf("%s: target %s not referenced: %+v", want.signal, want.target, refs)
		}
	}
	if missed := unprotected(refs, workspace); len(missed) != 0 {
		t.Errorf("the workspace holding the retired files is unprotected: %+v", refs)
	}

	t.Run("target not established", func(t *testing.T) {
		odd := filepath.Join(project, "odd.yml")
		// ".." after an absent component: the kernel's reading depends on
		// what "missing" would be.
		symlink(t, "missing/../compose.yml", odd)
		_, report := gatherServiceReferences(context.Background(),
			dockerOptions(fakeDockerSocket(t, dockerListing(t, map[string]string{composeConfigFilesLabel: odd}))))
		if report.Status != core.CollectorPartial || report.Unknowns != 1 || !strings.Contains(report.Detail, "could not resolve the compose config file") {
			t.Fatalf("report = %+v", report)
		}
	})
}

// gatherComposeFiles scans one container whose config_files label is label.
func gatherComposeFiles(t *testing.T, label string) ([]Reference, core.CollectorReport) {
	t.Helper()
	return gatherServiceReferences(context.Background(),
		dockerOptions(fakeDockerSocket(t, dockerListing(t, map[string]string{composeConfigFilesLabel: label}))))
}

// Review 3 of #282 (coordinator decision): a Compose list label splits
// before an absolute fragment for certain only when the previous path
// followed by a comma names nothing where its directory resolves to (a
// dangling link followed to its target, a missing directory as spelled).
// Any other outcome (that entry exists as anything at all, or the directory
// holding it cannot be resolved) leaves the evidence incomplete; the split
// paths are still referenced.
func TestDockerComposeCommaSplitsOnlyWhenCertain(t *testing.T) {
	base := dockerFixtureDir(t)
	next := filepath.Join(base, "next.yml")
	dir := filepath.Join(base, "dir")
	mkdirs(t, dir, filepath.Join(base, "subdir,"))
	for _, file := range []string{filepath.Join(base, "file"), filepath.Join(base, "regular,")} {
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	symlink(t, dir, filepath.Join(base, "linked,"))
	symlink(t, filepath.Join(base, "regular,"), filepath.Join(base, "filelink,"))
	symlink(t, filepath.Join(base, "gone"), filepath.Join(base, "dangling,"))
	symlink(t, filepath.Join(base, "loop,"), filepath.Join(base, "loop,"))
	symlink(t, filepath.Join(base, "gone"), filepath.Join(base, "stale"))
	symlink(t, dir, filepath.Join(base, "holder"))
	if err := os.WriteFile(filepath.Join(dir, "behind.yml,"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	symlink(t, filepath.Join(base, "cycle"), filepath.Join(base, "cycle"))
	for _, tc := range []struct {
		name, first string
		certain     bool
	}{
		{"nothing there", filepath.Join(base, "none"), true},
		{"a name too long", filepath.Join(base, strings.Repeat("x", 255)), true},
		{"absent under a resolving link", filepath.Join(base, "holder", "none"), true},
		{"a regular file", filepath.Join(base, "regular"), false},
		{"a directory", filepath.Join(base, "subdir"), false},
		{"a symlink to a directory", filepath.Join(base, "linked"), false},
		{"a symlink to a file", filepath.Join(base, "filelink"), false},
		{"a dangling symlink", filepath.Join(base, "dangling"), false},
		{"a symlink loop", filepath.Join(base, "loop"), false},
		{"a missing directory", filepath.Join(base, "missing", "compose.yml"), true},
		{"under a dangling link", filepath.Join(base, "stale", "compose.yml"), true},
		{"an entry behind a resolving link", filepath.Join(base, "holder", "behind.yml"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			label := tc.first + "," + next
			refs, report := gatherComposeFiles(t, label)
			if tc.certain {
				if report.Status != core.CollectorRan || report.Unknowns != 0 {
					t.Fatalf("report = %+v", report)
				}
			} else if report.Status != core.CollectorPartial || report.Unknowns != 1 ||
				!strings.Contains(report.Detail, composeConfigFilesLabel) || !strings.Contains(report.Detail, strconv.Quote(label)+" is ambiguous") {
				t.Fatalf("report = %+v", report)
			}
			for _, path := range []string{tc.first, next} {
				if _, ok := findReference(refs, path, "docker_compose_file"); !ok {
					t.Errorf("%s not referenced: %+v", path, refs)
				}
			}
			if _, ok := findReference(refs, label, "docker_compose_file"); ok {
				t.Errorf("the joined path is referenced: %+v", refs)
			}
		})
	}
	t.Run("under a regular file", func(t *testing.T) {
		// The path itself cannot be resolved, which alone leaves the
		// evidence incomplete, but nothing can be named under a file, so
		// the split is certain.
		first := filepath.Join(base, "file", "x")
		if paths, err := composePaths(first+","+next, noentry.Guard{}); err != nil || !slices.Equal(paths, []string{first, next}) {
			t.Fatalf("paths = %q, err = %v", paths, err)
		}
	})
	t.Run("in a directory closed to scans", func(t *testing.T) {
		// Never looked up: "exists," is there, and seeing it would make the
		// split uncertain. The other reading stays inside the closed
		// directory. A split outside it is still checked.
		closed := filepath.Join(base, "closed")
		mkdirs(t, filepath.Join(closed, "exists,"))
		symlink(t, closed, filepath.Join(base, "door"))
		guard := noentry.New([]string{closed})
		for _, dir := range []string{closed, filepath.Join(closed, "deeper"), filepath.Join(base, "door")} {
			first := filepath.Join(dir, "exists")
			if paths, err := composePaths(first+","+next, guard); err != nil || !slices.Equal(paths, []string{first, next}) {
				t.Errorf("%s: paths = %q, err = %v", first, paths, err)
			}
		}
		inside, open := filepath.Join(closed, "a.yml"), filepath.Join(base, "subdir")
		if paths, err := composePaths(strings.Join([]string{inside, open, next}, ","), guard); err == nil || !slices.Equal(paths, []string{inside, open, next}) {
			t.Errorf("open split after a closed one: paths = %q, err = %v", paths, err)
		}
	})
	t.Run("a directory that cannot be resolved", func(t *testing.T) {
		// The path itself cannot be resolved either, which alone leaves
		// the evidence incomplete; the split is not certain.
		first := filepath.Join(base, "cycle", "compose.yml")
		if paths, err := composePaths(first+","+next, noentry.Guard{}); err == nil || !slices.Equal(paths, []string{first, next}) {
			t.Fatalf("paths = %q, err = %v", paths, err)
		}
	})
}

// Review 3 of #282 (P1): deploy/current, led to a directory inside the
// checkout that was later replaced by a regular file. Following the link
// found a file, which settled the split, so the scan read as complete while
// nothing protected the checkout.
func TestDockerComposeCommaLinkToAReplacedDirectory(t *testing.T) {
	base := dockerFixtureDir(t)
	configs := filepath.Join(base, "checkout", "configs")
	deploy := filepath.Join(base, "deploy")
	mkdirs(t, configs, deploy)
	symlink(t, configs, filepath.Join(deploy, "current,"))
	if err := os.Remove(configs); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configs, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	first := filepath.Join(deploy, "current")
	refs, report := gatherComposeFiles(t, first+",/compose.yml")
	if report.Status != core.CollectorPartial || report.Unknowns != 1 || !strings.Contains(report.Detail, composeConfigFilesLabel) {
		t.Fatalf("the label could name a file under the checkout, yet the evidence is complete: report = %+v refs = %+v", report, refs)
	}
	for _, path := range []string{first, "/compose.yml"} {
		if _, ok := findReference(refs, path, "docker_compose_file"); !ok {
			t.Errorf("%s not referenced: %+v", path, refs)
		}
	}
}

// Review 3 of #282 (P3): paths sharing a retired ancestor used to keep
// every unresolved prefix open, so 64 paths gave 2,080 references. Each
// fragment now costs one check: the dangling ancestor is followed to its
// target, nothing there could continue a path, and every path is
// referenced once as spelled and once as resolved.
func TestDockerComposeCommaWorkIsLinear(t *testing.T) {
	base := dockerFixtureDir(t)
	stale := filepath.Join(base, "stale")
	retired := filepath.Join(base, "retired")
	symlink(t, retired, stale)
	paths := make([]string, 64)
	for i := range paths {
		paths[i] = filepath.Join(stale, "c"+strconv.Itoa(i)+".yml")
	}
	refs, report := gatherComposeFiles(t, strings.Join(paths, ","))
	if report.Status != core.CollectorRan || report.Unknowns != 0 {
		t.Fatalf("report = %+v", report)
	}
	if len(refs) != 2*len(paths) {
		t.Errorf("%d references for %d paths, want %d", len(refs), len(paths), 2*len(paths))
	}
	for _, path := range paths {
		for _, at := range []string{path, filepath.Join(retired, filepath.Base(path))} {
			if _, ok := findReference(refs, at, "docker_compose_file"); !ok {
				t.Errorf("%s not referenced", at)
			}
		}
	}
}

// Live dev2306 2026-12-03: running containers carry config_files labels
// of several files in a directory deleted since (no symlink involved). A
// missing directory cannot hold a joined path, so the split is certain and
// the evidence complete.
func TestDockerComposeCommaInADeletedDirectory(t *testing.T) {
	gone := filepath.Join(dockerFixtureDir(t), "admin-private-tools-2026-10-14")
	paths := []string{
		filepath.Join(gone, "docker-compose.yml"),
		filepath.Join(gone, "docker-compose.private-tools.yml"),
		filepath.Join(gone, "docker-compose.override.yml"),
	}
	refs, report := gatherComposeFiles(t, strings.Join(paths, ","))
	if report.Status != core.CollectorRan || report.Unknowns != 0 {
		t.Fatalf("report = %+v", report)
	}
	if len(refs) != len(paths) {
		t.Errorf("refs = %+v, want one per path", refs)
	}
	for _, path := range paths {
		if _, ok := findReference(refs, path, "docker_compose_file"); !ok {
			t.Errorf("%s not referenced: %+v", path, refs)
		}
	}
}
