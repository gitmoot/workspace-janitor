//go:build linux

package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gitmoot/workspace-janitor/internal/config"
	"github.com/gitmoot/workspace-janitor/internal/core"
	"github.com/gitmoot/workspace-janitor/internal/noentry"
)

// heldTrims is a policy whose cache trims reach two held directories. The
// policy names them through a symlinked parent, which validation compares as
// written, so only the run itself can refuse. A third target is free.
func heldTrims(t *testing.T, x *trimFixture, lowDisk string) (held []string, free string) {
	t.Helper()
	cache := filepath.Join(x.home, "cache")
	alias := filepath.Join(x.home, "alias")
	if err := os.MkdirAll(cache, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(x.home, alias); err != nil {
		t.Fatal(err)
	}
	target := func(name string) string {
		dir := filepath.Join(cache, name)
		writeFile(t, filepath.Join(dir, "CACHEDIR.TAG"), "Signature: 8a477f597d28d172789f06886806bc55\n")
		writeFile(t, filepath.Join(dir, "debug", ".cargo-lock"), "")
		writeFile(t, filepath.Join(dir, "debug", "deps", "evidence"), strings.Repeat("x", 1<<20))
		return filepath.Join(dir, "debug", "deps", "evidence")
	}
	heldTarget, free := target("held-target"), target("free-target")
	x.fill(t, 1<<20)
	inGoCache := filepath.Join(x.cache, "case", "evidence")
	writeFile(t, inGoCache, strings.Repeat("x", 1<<20))
	backdate(t, cache, 2*time.Hour)
	x.writePolicy(t, fmt.Sprintf(`roots:
  - path: %[1]s
protect:
  never_enter:
    - %[2]s/cache/held-target
    - %[2]s/go-build/case
collectors:
  deep_size: false
  git: false
  processes: false
  services: false
  proc_root: %[3]s
prevention:
  min_free_percent: 0
  cache_trim_interval: 2h
%[4]s  cache_trims:
    - kind: cargo-target
      path_glob: %[5]s
      max_bytes: 65536
    - kind: go-build
      path: %[6]s
      binary: %[7]s
      max_bytes: 65536
`, x.root, alias, x.proc, lowDisk, filepath.Join(cache, "*-target"), x.cache, x.gobin))
	return []string{heldTarget, inGoCache}, free
}

func checkHeldTrims(t *testing.T, held []string, free string) {
	t.Helper()
	for _, path := range held {
		if !exists(t, path) {
			t.Errorf("the trim deleted %s inside a held directory", path)
		}
	}
	if exists(t, free) {
		t.Error("control: the free target was not trimmed")
	}
}

func TestCacheTrimsStayOutOfHeldDirectories(t *testing.T) {
	x := newTrimFixture(t)
	held, free := heldTrims(t, x, "")
	out, stderr, code := x.run(t, "cycle")
	if code == ExitOK || !strings.Contains(out+stderr, noentry.Reason) {
		t.Errorf("cycle did not report the refused trim: exit %d %s %s", code, out, stderr)
	}
	checkHeldTrims(t, held, free)
}

func TestLowDiskTrimsStayOutOfHeldDirectories(t *testing.T) {
	x := newTrimFixture(t)
	held, free := heldTrims(t, x, fmt.Sprintf("  low_disk:\n    path: %s\n    min_free_bytes: 9223372036854775807\n    check_interval: 1s\n    min_interval: 1h\n", x.root))
	lines, stop := startWatch(t, x)
	deadline := time.After(60 * time.Second)
	for ran := false; !ran; {
		select {
		case line := <-lines:
			var report lowDiskLine
			if err := json.Unmarshal(line, &report); err != nil {
				t.Fatal(err)
			}
			ran = report.Reason == "low_disk" && report.LowDisk != nil && report.LowDisk.Status == "ran"
		case <-deadline:
			t.Fatal("the watcher never made the emergency run")
		}
	}
	stop()
	checkHeldTrims(t, held, free)
}

// Session projects become scan roots at run time; a held one must not.
func TestCategorySpecsLeaveOutHeldProjects(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"held", "open"} {
		if err := os.Mkdir(filepath.Join(root, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	policy := config.Policy{Roots: []config.Root{{Path: root}},
		WorkspaceArchiveCategories: []config.WorkspaceArchiveCategory{{Name: "s", Kind: config.CategoryOMPSessions, Roots: []string{root}}}}
	policy.Limits.MaxDirEntries = 10
	policy.Protect.NeverEnter = []string{filepath.Join(root, "held")}
	specs, err := categorySpecs(policy, false)
	if err != nil || len(specs) != 1 || specs[0].Path != filepath.Join(root, "open") {
		t.Fatalf("specs = %+v, %v; want only the open project", specs, err)
	}
	policy.Protect.NeverEnter = []string{root}
	if _, err := categorySpecs(policy, false); err == nil {
		t.Error("a held sessions root was listed")
	}
}

// Listed through a symlinked parent, the held directory's real parent is a
// cache that the cycle would move away and expire, content and all.
func TestCycleKeepsParentOfHeldDirectoryListedThroughLink(t *testing.T) {
	for _, held := range []bool{false, true} {
		t.Run(fmt.Sprintf("held=%t", held), func(t *testing.T) {
			f := newFixture(t)
			root, proc, units := filepath.Join(f.home, "workspace"), filepath.Join(f.home, "empty-proc"), filepath.Join(f.home, "units")
			evidence := filepath.Join(root, "cache", "held", "evidence")
			writeFile(t, evidence, strings.Repeat("x", 4096))
			// The recheck before a move reads service sources even when the
			// collector is off; the host's own must not decide this test.
			for _, dir := range []string{proc, units} {
				if err := os.MkdirAll(dir, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink(root, filepath.Join(f.home, "alias")); err != nil {
				t.Fatal(err)
			}
			backdate(t, root, 48*time.Hour)
			protect := ""
			if held {
				protect = "protect:\n  never_enter:\n    - " + filepath.Join(f.home, "alias", "cache", "held") + "\n"
			}
			f.writePolicy(t, "roots:\n  - path: "+root+"\n"+protect+"collectors:\n  git: false\n  processes: false\n  services: false\n  proc_root: "+proc+
				"\n  systemd_dirs: ["+units+"]\n  cron_paths: []\n  pm2_dumps: []\ncaches:\n  - name: c\n    path: "+filepath.Join(root, "cache")+"\n    action: quarantine\n    retention: none\nretention:\n  delete_enabled: true\nprevention:\n  auto_quarantine: true\n  auto_expire: true\n  min_free_percent: 0\n")
			out, stderr, code := f.run(t, "cycle")
			if exists(t, evidence) != held {
				t.Fatalf("evidence in place = %t, want %t (exit %d)\n%s\n%s", !held, held, code, out, stderr)
			}
		})
	}
}

// The provider empties the cache itself, so no walk of ours can stop at the
// held directory: an approved prune must not start.
func TestPruneRefusesStoreWithHeldDirectoryListedThroughLink(t *testing.T) {
	for _, held := range []bool{false, true} {
		t.Run(fmt.Sprintf("held=%t", held), func(t *testing.T) {
			r := newRecoveryFixture(t)
			if err := os.Symlink(r.root, filepath.Join(r.home, "alias")); err != nil {
				t.Fatal(err)
			}
			protect := ""
			if held {
				protect = "protect:\n  never_enter:\n    - " + filepath.Join(r.home, "alias", ".cache", "go-build", "00") + "\n"
			}
			// Without a size limit no measurement stops the plan first.
			r.writePolicy(t, "roots:\n  - path: "+r.root+"\n    max_depth: 2\n"+protect+"collectors:\n  git: false\n  processes: false\n  services: false\n  proc_root: "+r.proc+
				"\n  systemd_dirs: ["+r.services+"]\n  cron_paths: []\n  pm2_dumps: []\ncaches:\n  - name: retired-build\n    path: "+r.cache+"\n    action: delete_candidate\n    dedicated: true\n    official_binary: "+r.binary+"\n")
			if _, stderr, code := r.run(t, "scan"); code != ExitOK {
				t.Fatalf("scan: %s", stderr)
			}
			out, stderr, code := r.run(t, "--format", "json", "plan", "--no-jev")
			var doc struct {
				Data struct {
					Plan core.Plan `json:"plan"`
				} `json:"data"`
			}
			if code != ExitOK || json.Unmarshal([]byte(out), &doc) != nil {
				t.Fatalf("plan: %d %s %s", code, stderr, out)
			}
			for _, action := range doc.Data.Plan.Actions {
				if action.Path != r.cache || action.Kind != core.ActionDeleteCandidate {
					continue
				}
				if _, stderr, code := r.run(t, "plan", "--plan", doc.Data.Plan.ID, "--approve", action.ID, "--no-jev"); code != ExitOK {
					t.Fatalf("approve: %s", stderr)
				}
				out, stderr, _ = r.run(t, "apply", "--prune", "--action", action.ID, "--confirm", "--dry-run=false")
			}
			if exists(t, r.payload) != held {
				t.Fatalf("payload in place = %t, want %t: %s %s", !held, held, out, stderr)
			}
		})
	}
}

// The same store spelled through the link, the held directory by its real path.
func TestPruneRefusesStoreSpelledThroughLink(t *testing.T) {
	for _, held := range []bool{false, true} {
		t.Run(fmt.Sprintf("held=%t", held), func(t *testing.T) {
			r := newRecoveryFixture(t)
			// A root may not be a link itself; its parent may.
			alias := filepath.Join(t.TempDir(), "alias")
			if err := os.Symlink(r.home, alias); err != nil {
				t.Fatal(err)
			}
			root := filepath.Join(alias, filepath.Base(r.root))
			cache := filepath.Join(root, ".cache", "go-build")
			protect := ""
			if held {
				protect = "protect:\n  never_enter:\n    - " + filepath.Join(r.cache, "00") + "\n"
			}
			// Without a size limit no measurement stops the plan first.
			r.writePolicy(t, "roots:\n  - path: "+root+"\n    max_depth: 2\n"+protect+"collectors:\n  git: false\n  processes: false\n  services: false\n  proc_root: "+r.proc+
				"\n  systemd_dirs: ["+r.services+"]\n  cron_paths: []\n  pm2_dumps: []\ncaches:\n  - name: retired-build\n    path: "+cache+"\n    action: delete_candidate\n    dedicated: true\n    official_binary: "+r.binary+"\n")
			if _, stderr, code := r.run(t, "scan"); code != ExitOK {
				t.Fatalf("scan: %s", stderr)
			}
			out, stderr, code := r.run(t, "--format", "json", "plan", "--no-jev")
			var doc struct {
				Data struct {
					Plan core.Plan `json:"plan"`
				} `json:"data"`
			}
			if code != ExitOK || json.Unmarshal([]byte(out), &doc) != nil {
				t.Fatalf("plan: %d %s %s", code, stderr, out)
			}
			for _, action := range doc.Data.Plan.Actions {
				if action.Path != cache || action.Kind != core.ActionDeleteCandidate {
					continue
				}
				if _, stderr, code := r.run(t, "plan", "--plan", doc.Data.Plan.ID, "--approve", action.ID, "--no-jev"); code != ExitOK {
					t.Fatalf("approve: %s", stderr)
				}
				out, stderr, _ = r.run(t, "apply", "--prune", "--action", action.ID, "--confirm", "--dry-run=false")
			}
			if exists(t, r.payload) != held {
				t.Fatalf("payload in place = %t, want %t: %s %s", !held, held, out, stderr)
			}
		})
	}
}
