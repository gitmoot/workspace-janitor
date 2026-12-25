//go:build linux

package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gitmoot/workspace-janitor/internal/config"
)

const lockChildHome = "JANITOR_TEST_LOCK_HOME"

func TestApplyLockRejectsSecondProcess(t *testing.T) {
	f := newFixture(t)
	root := filepath.Join(f.home, "workspace")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	f.writePolicy(t, "roots:\n  - path: "+root+"\ncollectors:\n  git: false\n  processes: false\n  services: false\n")
	if _, stderr, code := f.run(t, "scan"); code != ExitOK {
		t.Fatalf("scan: %s", stderr)
	}
	paths, err := config.ResolvePaths(config.MapLookup(f.env), config.Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	unlock, err := lockApply(context.Background(), paths.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(os.Args[0], "-test.run=^TestApplyLockChild$")
	child.Env = append(os.Environ(), lockChildHome+"="+f.home)
	if output, err := child.CombinedOutput(); err != nil {
		unlock()
		t.Fatalf("second process bypassed lock: %v %s", err, output)
	}
	unlock()
	_, stderr, code := f.run(t, "apply", "--expire", "--confirm", "--dry-run=false")
	if code != ExitError || !strings.Contains(stderr, "deletion is disabled by policy") {
		t.Fatalf("lock did not release for next process: exit=%d %s", code, stderr)
	}
}

func TestApplyLockChild(t *testing.T) {
	home := os.Getenv(lockChildHome)
	if home == "" {
		return
	}
	var stderr bytes.Buffer
	code := Run(context.Background(), Options{Args: []string{"apply", "--expire", "--confirm", "--dry-run=false"},
		Stdout: &bytes.Buffer{}, Stderr: &stderr, Lookup: config.MapLookup(map[string]string{config.EnvHome: home})})
	if code != ExitError || !strings.Contains(stderr.String(), "another janitor apply or restore is active") {
		t.Fatalf("concurrent apply not refused: exit=%d %s", code, stderr.String())
	}
}

// A cleanup of the watcher that holds the apply lock when the cycle reaches
// its quarantine delays the cycle; it does not cost it that day's run (#370).
func TestCycleWaitsForApplyLock(t *testing.T) {
	f := newFixture(t)
	root := filepath.Join(f.home, "workspace")
	cache := filepath.Join(root, "build-cache")
	proc := filepath.Join(f.home, "empty-proc")
	units := filepath.Join(f.home, "systemd")
	for _, path := range []string{cache, proc, units} {
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	f.writePolicy(t, "roots:\n  - path: "+root+"\ncollectors:\n  git: false\n  processes: false\n  services: true\n  proc_root: "+proc+"\n  systemd_dirs:\n    - "+units+"\n  cron_paths: []\n  pm2_dumps: []\n"+
		"caches:\n  - name: build\n    path: "+cache+"\n    action: quarantine\n    retention: none\n"+
		"retention:\n  delete_enabled: true\nprevention:\n  auto_quarantine: true\n  auto_expire: true\n  min_free_percent: 0\n")
	paths, err := config.ResolvePaths(config.MapLookup(f.env), config.Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	if err := config.EnsureDir(paths.StateDir); err != nil {
		t.Fatal(err)
	}
	unlock, err := lockApply(context.Background(), paths.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		stderr string
		code   ExitCode
	}
	done := make(chan result, 1)
	go func() {
		_, stderr, code := f.run(t, "cycle")
		done <- result{stderr, code}
	}()
	select {
	case got := <-done:
		unlock()
		t.Fatalf("cycle finished while the apply lock was held: exit=%d %s", got.code, got.stderr)
	case <-time.After(2 * time.Second):
	}
	if _, err := os.Lstat(cache); err != nil {
		t.Fatalf("cache was moved without the apply lock: %v", err)
	}
	unlock()
	if got := <-done; got.code != ExitOK {
		t.Fatalf("cycle after the lock was released: exit=%d %s", got.code, got.stderr)
	}
	if _, err := os.Lstat(cache); !os.IsNotExist(err) {
		t.Fatalf("cycle did not remove the regenerable cache: %v", err)
	}
}

func TestApplyLockWaitIsBounded(t *testing.T) {
	dir := t.TempDir()
	unlock, err := lockApply(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if _, err := lockApply(withApplyLockWait(context.Background(), 150*time.Millisecond), dir); err == nil || !strings.Contains(err.Error(), "another janitor apply or restore is active") {
		t.Fatalf("held lock after the wait: %v", err)
	}
	ctx, cancel := context.WithTimeout(withApplyLockWait(context.Background(), time.Hour), 150*time.Millisecond)
	defer cancel()
	if _, err := lockApply(ctx, dir); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("cancelled wait: %v", err)
	}
}
