//go:build linux

package action

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gitmoot/workspace-janitor/internal/collect"
	"github.com/gitmoot/workspace-janitor/internal/core"
	"github.com/gitmoot/workspace-janitor/internal/safety"
	"github.com/gitmoot/workspace-janitor/internal/store"
)

func fixtureEngine(t *testing.T) (*Engine, string, *time.Time) {
	t.Helper()
	base := t.TempDir()
	root := filepath.Join(base, "workspace")
	state := filepath.Join(base, "state")
	proc := filepath.Join(base, "proc")
	units := filepath.Join(base, "units")
	for _, p := range []string{root, state, proc, units} {
		if err := os.MkdirAll(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	db, err := store.Open(context.Background(), filepath.Join(state, "janitor.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	now := time.Now().UTC()
	quarantine := filepath.Join(state, "quarantine")
	return &Engine{DB: db, QuarantineDir: quarantine, Policy: safety.Policy{StateDir: state, QuarantineDir: quarantine, ProtectedPaths: []string{state, quarantine}},
		Collect: collect.Options{Git: true, Processes: true, Services: true, ProcRoot: proc, ServiceSources: collect.ServiceSources{SystemdDirs: []string{units}},
			Limits: collect.Limits{GitTimeout: 5 * time.Second, CommandTimeout: 5 * time.Second, MaxEntries: 300, MaxDirEntries: 300, DeepSizeMaxEntries: 300, DeepSizeMaxDepth: 5}},
		Now: func() time.Time { return now }}, root, &now
}

func prepareFixture(t *testing.T, e *Engine, source string, retention core.Retention) core.CleanupItem {
	t.Helper()
	ctx := context.Background()
	entry, err := e.recollect(ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	act := core.Action{ID: "action-1", PlanID: "plan-1", Path: source, Kind: core.ActionQuarantine, Status: core.ActionPending, Retention: retention, FilesystemID: entry.FilesystemID, CreatedAt: e.now(), Fingerprint: entry.Fingerprint}
	item, err := e.Prepare(ctx, core.CleanupItem{CleanupID: "cleanup-fixture", PlanID: act.PlanID, ActionID: act.ID, Source: source, Entry: entry, Action: act})
	if err != nil {
		t.Fatal(err)
	}
	return item
}

func TestQuarantineRestorePreservesObjectAndRefusesCollision(t *testing.T) {
	for _, kind := range []string{"file", "directory", "symlink", "standalone_repo"} {
		t.Run(kind, func(t *testing.T) {
			e, root, _ := fixtureEngine(t)
			ctx := context.Background()
			source := filepath.Join(root, "artifact")
			switch kind {
			case "file":
				if err := os.WriteFile(source, []byte("payload"), 0600); err != nil {
					t.Fatal(err)
				}
			case "directory":
				if err := os.Mkdir(source, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(source, "child"), []byte("data"), 0600); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.WriteFile(filepath.Join(root, "target"), []byte("target"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("target", source); err != nil {
					t.Fatal(err)
				}
			case "standalone_repo":
				if err := os.Mkdir(source, 0700); err != nil {
					t.Fatal(err)
				}
				fixtureGit(t, root, source, "init")
				if err := os.WriteFile(filepath.Join(source, "README"), []byte("fixture"), 0600); err != nil {
					t.Fatal(err)
				}
				fixtureGit(t, root, source, "add", "README")
				fixtureGit(t, root, source, "commit", "-m", "fixture")
				remote := filepath.Join(root, "upstream.git")
				if err := os.Mkdir(remote, 0700); err != nil {
					t.Fatal(err)
				}
				fixtureGit(t, root, remote, "init", "--bare")
				fixtureGit(t, root, source, "remote", "add", "origin", remote)
				fixtureGit(t, root, source, "push", "-u", "origin", "HEAD")
			}
			before, err := os.Lstat(source)
			if err != nil {
				t.Fatal(err)
			}
			item := prepareFixture(t, e, source, core.Retention30Days)
			item, err = e.Quarantine(ctx, item)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := os.Lstat(source); !os.IsNotExist(err) {
				t.Fatalf("source after move: %v", err)
			}
			moved, err := os.Lstat(item.Destination)
			if err != nil {
				t.Fatal(err)
			}
			if !os.SameFile(before, moved) || before.Mode() != moved.Mode() || !before.ModTime().Equal(moved.ModTime()) {
				t.Fatal("rename changed object identity, mode or timestamp")
			}
			if kind == "symlink" {
				link, err := os.Readlink(item.Destination)
				if err != nil || link != "target" {
					t.Fatalf("symlink changed: %q %v", link, err)
				}
			}
			if err := os.WriteFile(source, []byte("occupied"), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := e.Restore(ctx, item); err == nil {
				t.Fatal("restore overwrote occupied source")
			}
			if raw, err := os.ReadFile(source); err != nil || string(raw) != "occupied" {
				t.Fatalf("occupied source changed: %q %v", raw, err)
			}
			if err := os.Remove(source); err != nil {
				t.Fatal(err)
			}
			item, err = e.Restore(ctx, item)
			if err != nil {
				t.Fatal(err)
			}
			if item.State != core.CleanupRestored {
				t.Fatalf("state %s", item.State)
			}
			restored, err := os.Lstat(source)
			if err != nil {
				t.Fatal(err)
			}
			if !os.SameFile(before, restored) || before.Mode() != restored.Mode() || !before.ModTime().Equal(restored.ModTime()) {
				t.Fatal("restore did not preserve object metadata")
			}
		})
	}
}

func TestQuarantineRestoresRegisteredLinkedWorktree(t *testing.T) {
	owner, linked, _, home := linkedFixture(t)
	e, _, _ := fixtureEngine(t)
	remote := filepath.Join(filepath.Dir(owner), "upstream.git")
	if err := os.Mkdir(remote, 0700); err != nil {
		t.Fatal(err)
	}
	fixtureGit(t, home, remote, "init", "--bare")
	fixtureGit(t, home, owner, "remote", "add", "origin", remote)
	fixtureGit(t, home, linked, "push", "-u", "origin", "HEAD")
	ctx := context.Background()
	item := prepareFixture(t, e, linked, core.Retention30Days)
	if item.Entry.Git == nil || item.Entry.Git.WorktreeOf != owner {
		t.Fatalf("not a registered linked worktree: %+v", item.Entry.Git)
	}
	item, err := e.Quarantine(ctx, item)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyLinkedWorktree(ctx, owner, item.Destination); err != nil {
		t.Fatalf("moved worktree lost Git registration: %v", err)
	}
	item, err = e.Restore(ctx, item)
	if err != nil || item.State != core.CleanupRestored {
		t.Fatalf("restore linked worktree: %+v %v", item, err)
	}
	if err := VerifyLinkedWorktree(ctx, owner, linked); err != nil {
		t.Fatalf("restored worktree lost Git registration: %v", err)
	}
}

func TestQuarantineRefusesOccupiedDestinationWithoutMovingSource(t *testing.T) {
	e, root, _ := fixtureEngine(t)
	source := filepath.Join(root, "candidate")
	if err := os.WriteFile(source, []byte("source"), 0600); err != nil {
		t.Fatal(err)
	}
	item := prepareFixture(t, e, source, core.Retention30Days)
	if err := os.WriteFile(item.Destination, []byte("occupied"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Quarantine(context.Background(), item); err == nil {
		t.Fatal("overwrote occupied destination")
	}
	for path, want := range map[string]string{source: "source", item.Destination: "occupied"} {
		raw, err := os.ReadFile(path)
		if err != nil || string(raw) != want {
			t.Fatalf("%s changed: %q %v", path, raw, err)
		}
	}
}

// Revalidation observes the source's directory one level deep. A sibling the
// walk cannot read, such as a dangling symlink, says nothing about the source
// and must not refuse it (live 2026-12-09: /root/.codex-shared-sessions
// refused every quarantine of a /root child). The source's own unknown state
// still refuses.
func TestQuarantineIgnoresAnUnreadableSiblingButNotAnUnreadableSource(t *testing.T) {
	t.Run("dangling sibling", func(t *testing.T) {
		e, root, _ := fixtureEngine(t)
		source := filepath.Join(root, "cache")
		if err := os.Mkdir(source, 0700); err != nil {
			t.Fatal(err)
		}
		item := prepareFixture(t, e, source, core.Retention30Days)
		if err := os.Symlink(filepath.Join(root, "gone"), filepath.Join(root, "dangling")); err != nil {
			t.Fatal(err)
		}
		item, err := e.Quarantine(context.Background(), item)
		if err != nil || item.State != core.CleanupQuarantined {
			t.Fatalf("an unreadable sibling refused the source: state %s, %v", item.State, err)
		}
	})
	t.Run("dangling source", func(t *testing.T) {
		e, root, _ := fixtureEngine(t)
		target := filepath.Join(root, "target")
		if err := os.WriteFile(target, []byte("target"), 0600); err != nil {
			t.Fatal(err)
		}
		source := filepath.Join(root, "link")
		if err := os.Symlink(target, source); err != nil {
			t.Fatal(err)
		}
		item := prepareFixture(t, e, source, core.Retention30Days)
		if err := os.Remove(target); err != nil {
			t.Fatal(err)
		}
		_, err := e.Quarantine(context.Background(), item)
		if err == nil || !strings.Contains(err.Error(), source+" is not fully observed") {
			t.Fatalf("quarantine of a source whose own state is unknown: want the filesystem evidence gate to refuse it, got %v", err)
		}
		if _, err := os.Lstat(source); err != nil {
			t.Fatalf("refused source moved: %v", err)
		}
	})
}

// Expiry re-checks the original pathname, where the source is absent after
// quarantine. A complete listing of its directory observes that absence even
// when a sibling cannot be read; a truncated listing does not.
func TestExpiryObservesTheOriginalPathDespiteAnUnreadableSibling(t *testing.T) {
	quarantined := func(t *testing.T) (*Engine, string, *time.Time, core.CleanupItem) {
		e, root, clock := fixtureEngine(t)
		source := filepath.Join(root, "cache")
		if err := os.Mkdir(source, 0700); err != nil {
			t.Fatal(err)
		}
		item, err := e.Quarantine(context.Background(), prepareFixture(t, e, source, core.Retention30Days))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(root, "gone"), filepath.Join(root, "dangling")); err != nil {
			t.Fatal(err)
		}
		*clock = clock.Add(31 * 24 * time.Hour)
		return e, root, clock, item
	}
	t.Run("complete listing", func(t *testing.T) {
		e, _, _, item := quarantined(t)
		item, err := e.Delete(context.Background(), item)
		if err != nil || item.State != core.CleanupDeleted {
			t.Fatalf("an unreadable sibling blocked expiry: state %s, %v", item.State, err)
		}
	})
	t.Run("truncated listing", func(t *testing.T) {
		e, root, _, item := quarantined(t)
		for _, name := range []string{"one", "two", "three"} {
			if err := os.WriteFile(filepath.Join(root, name), []byte(name), 0600); err != nil {
				t.Fatal(err)
			}
		}
		e.Collect.Limits.MaxDirEntries = 2
		item, err := e.Delete(context.Background(), item)
		if err == nil || item.State == core.CleanupDeleted || !strings.Contains(err.Error(), "was truncated") {
			t.Fatalf("expired on a truncated listing of the original directory: state %s, %v", item.State, err)
		}
		if _, err := os.Lstat(item.Destination); err != nil {
			t.Fatalf("refused receipt removed: %v", err)
		}
	})
}

func TestPreparedManifestRecoversAfterInterruptedWrite(t *testing.T) {
	e, root, _ := fixtureEngine(t)
	ctx := context.Background()
	source := filepath.Join(root, "candidate")
	if err := os.WriteFile(source, []byte("payload"), 0600); err != nil {
		t.Fatal(err)
	}
	item := prepareFixture(t, e, source, core.Retention30Days)
	path := filepath.Join(filepath.Dir(item.Destination), "manifest.json")
	// Crash between journal commit and receipt install: no manifest, and no
	// directory either (#378).
	if err := os.RemoveAll(filepath.Dir(filepath.Dir(path))); err != nil {
		t.Fatal(err)
	}
	if verdict, err := e.QuarantineCheck(context.Background(), item); err != nil || !verdict.Allows(item.Action.Kind) {
		t.Fatalf("check refuses a move that recreates its directory: %+v %v", verdict, err)
	}
	item, err := e.Quarantine(ctx, item)
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(path); err != nil || !strings.Contains(string(raw), item.Source) {
		t.Fatalf("recovered manifest cannot reconstruct moved source: %v", err)
	}
	if item.State != core.CleanupQuarantined {
		t.Fatalf("move state: %s", item.State)
	}
}

func TestFailedJournalInsertLeavesNoBlockingManifest(t *testing.T) {
	e, root, _ := fixtureEngine(t)
	ctx := context.Background()
	source := filepath.Join(root, "candidate")
	if err := os.WriteFile(source, []byte("payload"), 0600); err != nil {
		t.Fatal(err)
	}
	active := prepareFixture(t, e, source, core.Retention30Days)
	entry, err := e.recollect(ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	act := active.Action
	act.ID, act.PlanID = "action-2", "plan-2"
	attempt := core.CleanupItem{CleanupID: "cleanup-new", PlanID: act.PlanID, ActionID: act.ID, Source: source, Entry: entry, Action: act}
	if _, err := e.Prepare(ctx, attempt); err == nil {
		t.Fatal("duplicate active source was accepted")
	}
	manifest := filepath.Join(e.QuarantineDir, attempt.CleanupID, attempt.ActionID, "manifest.json")
	if _, err := os.Lstat(manifest); !os.IsNotExist(err) {
		t.Fatalf("failed insert left an orphan manifest: %v", err)
	}
	if _, err := e.Restore(ctx, active); err != nil {
		t.Fatal(err)
	}
	retry, err := e.Prepare(ctx, attempt)
	if err != nil || retry.State != core.CleanupPrepared {
		t.Fatalf("failed insert blocked retry: %+v %v", retry, err)
	}
}

func TestPrepareRejectsReceiptPathTraversal(t *testing.T) {
	e, root, _ := fixtureEngine(t)
	source := filepath.Join(root, "candidate")
	if err := os.WriteFile(source, []byte("payload"), 0600); err != nil {
		t.Fatal(err)
	}
	entry, err := e.recollect(context.Background(), source)
	if err != nil {
		t.Fatal(err)
	}
	for _, ids := range [][2]string{{"cleanup-fixture", "../../escaped"}, {"../../escaped", "action-safe"}} {
		act := core.Action{ID: ids[1], PlanID: "plan-1", Path: source, Kind: core.ActionQuarantine, Status: core.ActionPending,
			Retention: core.Retention30Days, FilesystemID: entry.FilesystemID, CreatedAt: e.now()}
		_, err := e.Prepare(context.Background(), core.CleanupItem{CleanupID: ids[0], PlanID: act.PlanID, ActionID: act.ID, Source: source, Entry: entry, Action: act})
		if err == nil || !strings.Contains(err.Error(), "single safe path component") {
			t.Fatalf("unsafe ID accepted: %v", err)
		}
	}
	if _, err := os.Lstat(filepath.Join(filepath.Dir(e.QuarantineDir), "escaped")); !os.IsNotExist(err) {
		t.Fatalf("ID escaped receipt root: %v", err)
	}
}

func TestQuarantineRefusesSymlinkedDestination(t *testing.T) {
	e, root, _ := fixtureEngine(t)
	source := filepath.Join(root, "candidate")
	if err := os.WriteFile(source, []byte("payload"), 0600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.Mkdir(outside, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, e.QuarantineDir); err != nil {
		t.Fatal(err)
	}
	entry, err := e.recollect(context.Background(), source)
	if err != nil {
		t.Fatal(err)
	}
	act := core.Action{ID: "action-1", PlanID: "plan-1", Path: source, Kind: core.ActionQuarantine, Status: core.ActionPending, Retention: core.Retention30Days, FilesystemID: entry.FilesystemID, CreatedAt: e.now()}
	_, err = e.Prepare(context.Background(), core.CleanupItem{CleanupID: "cleanup-fixture", PlanID: act.PlanID, ActionID: act.ID, Source: source, Entry: entry, Action: act})
	if err == nil || !strings.Contains(err.Error(), "without symlinks") {
		t.Fatalf("symlinked quarantine directory not refused: %v", err)
	}
	if _, err := os.Lstat(source); err != nil {
		t.Fatal("refusal mutated source")
	}
	if entries, err := os.ReadDir(outside); err != nil || len(entries) != 0 {
		t.Fatalf("symlink target changed: %v %v", entries, err)
	}
}

func TestCrossFilesystemQuarantineRefusesBeforeMove(t *testing.T) {
	e, root, _ := fixtureEngine(t)
	source := filepath.Join(root, "candidate")
	if err := os.WriteFile(source, []byte("payload"), 0600); err != nil {
		t.Fatal(err)
	}
	shm, err := os.MkdirTemp("/dev/shm", "janitor-cross-device-")
	if err != nil {
		t.Skipf("no independent fixture filesystem: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(shm) })
	left, err := os.Lstat(source)
	if err != nil {
		t.Fatal(err)
	}
	right, err := os.Stat(shm)
	if err != nil {
		t.Fatal(err)
	}
	if filesystemID(left).Device == filesystemID(right).Device {
		t.Skip("fixture filesystems are the same device")
	}
	e.QuarantineDir = filepath.Join(shm, "quarantine")
	entry, err := e.recollect(context.Background(), source)
	if err != nil {
		t.Fatal(err)
	}
	act := core.Action{ID: "action-1", PlanID: "plan-1", Path: source, Kind: core.ActionQuarantine, Status: core.ActionPending, Retention: core.Retention30Days, FilesystemID: entry.FilesystemID, CreatedAt: e.now()}
	_, err = e.Prepare(context.Background(), core.CleanupItem{CleanupID: "cleanup-fixture", PlanID: act.PlanID, ActionID: act.ID, Source: source, Entry: entry, Action: act})
	if err == nil || !strings.Contains(err.Error(), "cross-filesystem") {
		t.Fatalf("cross-device move not refused: %v", err)
	}
	if _, err := os.Lstat(source); err != nil {
		t.Fatal("refusal mutated original")
	}
}

func TestRestartReconcilesMovedButUnjournaledItem(t *testing.T) {
	e, root, _ := fixtureEngine(t)
	ctx := context.Background()
	source := filepath.Join(root, "candidate")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	item := prepareFixture(t, e, source, core.Retention30Days)
	if err := renameNoReplace(source, item.Destination, item.Entry.FilesystemID); err != nil {
		t.Fatal(err)
	}
	path := e.DB.Path()
	if err := e.DB.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := store.OpenExisting(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	e.DB = db
	items, err := e.Items(ctx, item.CleanupID)
	if err != nil || len(items) != 1 || items[0].State != core.CleanupPrepared {
		t.Fatalf("restart lost prepared receipt: %+v %v", items, err)
	}
	item, err = e.Reconcile(ctx, items[0])
	if err != nil {
		t.Fatal(err)
	}
	if item.State != core.CleanupQuarantined || item.Quarantined == nil {
		t.Fatalf("move not recovered: %+v", item)
	}
	item, err = e.Restore(ctx, item)
	if err != nil || item.State != core.CleanupRestored {
		t.Fatalf("restoration after crash: %+v %v", item, err)
	}
}

func TestPreparedReceiptCanBeCancelledAndSourceReplanned(t *testing.T) {
	e, root, _ := fixtureEngine(t)
	ctx := context.Background()
	source := filepath.Join(root, "candidate")
	if err := os.WriteFile(source, []byte("unchanged"), 0600); err != nil {
		t.Fatal(err)
	}
	first := prepareFixture(t, e, source, core.Retention30Days)
	cancelled, err := e.Restore(ctx, first)
	if err != nil || cancelled.State != core.CleanupRestored {
		t.Fatalf("cancel prepared receipt: %+v %v", cancelled, err)
	}
	if raw, err := os.ReadFile(source); err != nil || string(raw) != "unchanged" {
		t.Fatalf("source changed: %q %v", raw, err)
	}
	entry, err := e.recollect(ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	act := first.Action
	act.ID, act.PlanID, act.CreatedAt = "action-2", "plan-2", e.now()
	act.FilesystemID, act.Fingerprint = entry.FilesystemID, entry.Fingerprint
	second, err := e.Prepare(ctx, core.CleanupItem{CleanupID: "cleanup-new", PlanID: act.PlanID, ActionID: act.ID, Source: source, Entry: entry, Action: act})
	if err != nil || second.State != core.CleanupPrepared {
		t.Fatalf("cancelled receipt still claims source: %+v %v", second, err)
	}
}

func TestRestartRecoversPartiallyAppliedBatchIndependently(t *testing.T) {
	e, root, _ := fixtureEngine(t)
	ctx := context.Background()
	first, second := filepath.Join(root, "first"), filepath.Join(root, "second")
	for _, path := range []string{first, second} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	a := prepareFixture(t, e, first, core.Retention30Days)
	entry, err := e.recollect(ctx, second)
	if err != nil {
		t.Fatal(err)
	}
	act := core.Action{ID: "action-2", PlanID: "plan-1", Path: second, Kind: core.ActionQuarantine,
		Status: core.ActionPending, Retention: core.Retention30Days, FilesystemID: entry.FilesystemID,
		Fingerprint: entry.Fingerprint, CreatedAt: e.now()}
	b, err := e.Prepare(ctx, core.CleanupItem{CleanupID: a.CleanupID, PlanID: act.PlanID, ActionID: act.ID,
		Source: second, Entry: entry, Action: act})
	if err != nil {
		t.Fatal(err)
	}
	if err := renameNoReplace(first, a.Destination, a.Entry.FilesystemID); err != nil {
		t.Fatal(err)
	}
	path := e.DB.Path()
	if err := e.DB.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := store.OpenExisting(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	e.DB = db
	items, err := e.Items(ctx, a.CleanupID)
	if err != nil || len(items) != 2 {
		t.Fatalf("partial batch journal: %+v %v", items, err)
	}
	for _, item := range items {
		item, err = e.Reconcile(ctx, item)
		if err != nil {
			t.Fatal(err)
		}
		if item.ActionID == a.ActionID && item.State != core.CleanupQuarantined {
			t.Fatalf("moved item not recovered: %s", item.State)
		}
		if item.ActionID == b.ActionID {
			if item.State != core.CleanupPrepared {
				t.Fatalf("unmoved item changed: %s", item.State)
			}
			item, err = e.Quarantine(ctx, item)
			if err != nil {
				t.Fatal(err)
			}
		}
		item, err = e.Restore(ctx, item)
		if err != nil || item.State != core.CleanupRestored {
			t.Fatalf("independent restore: %+v %v", item, err)
		}
	}
}

func TestPartialMoveCanRestoreWithoutCollectorAfterRestart(t *testing.T) {
	e, root, _ := fixtureEngine(t)
	ctx := context.Background()
	source := filepath.Join(root, "candidate")
	if err := os.WriteFile(source, []byte("payload"), 0600); err != nil {
		t.Fatal(err)
	}
	item := prepareFixture(t, e, source, core.Retention30Days)
	if err := renameNoReplace(source, item.Destination, item.Entry.FilesystemID); err != nil {
		t.Fatal(err)
	}
	path := e.DB.Path()
	if err := e.DB.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := store.OpenExisting(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	e.DB = db
	e.Collect.ProcRoot = filepath.Join(root, "unavailable-proc")
	items, err := e.Items(ctx, item.CleanupID)
	if err != nil || len(items) != 1 {
		t.Fatalf("missing receipt: %v", err)
	}
	item, err = e.Restore(ctx, items[0])
	if err != nil || item.State != core.CleanupRestored {
		t.Fatalf("partial restore refused: %+v %v", item, err)
	}
	if raw, err := os.ReadFile(source); err != nil || string(raw) != "payload" {
		t.Fatalf("recovered content: %q %v", raw, err)
	}
}

func TestRestartReconcilesCompletedRestore(t *testing.T) {
	e, root, _ := fixtureEngine(t)
	ctx := context.Background()
	source := filepath.Join(root, "candidate")
	if err := os.WriteFile(source, []byte("payload"), 0600); err != nil {
		t.Fatal(err)
	}
	item := prepareFixture(t, e, source, core.Retention30Days)
	item, err := e.Quarantine(ctx, item)
	if err != nil {
		t.Fatal(err)
	}
	if err := renameNoReplace(item.Destination, source, item.Entry.FilesystemID); err != nil {
		t.Fatal(err)
	}
	path := e.DB.Path()
	if err := e.DB.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := store.OpenExisting(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	e.DB = db
	items, err := e.Items(ctx, item.CleanupID)
	if err != nil || len(items) != 1 {
		t.Fatalf("missing receipt after restart: %v", err)
	}
	item, err = e.Restore(ctx, items[0])
	if err != nil || item.State != core.CleanupRestored {
		t.Fatalf("restore reconciliation: %+v %v", item, err)
	}
}

func TestExpiredUnchangedItemDeletesOnlyAfterSecondEvaluation(t *testing.T) {
	e, root, clock := fixtureEngine(t)
	ctx := context.Background()
	source := filepath.Join(root, "candidate")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "child"), []byte("nested"), 0600); err != nil {
		t.Fatal(err)
	}
	item := prepareFixture(t, e, source, core.Retention30Days)
	item, err := e.Quarantine(ctx, item)
	if err != nil {
		t.Fatal(err)
	}
	if early, err := e.Delete(ctx, item); err == nil || early.State != core.CleanupQuarantined {
		t.Fatalf("early deletion changed state: %+v %v", early, err)
	}
	if _, err := os.Lstat(item.Destination); err != nil {
		t.Fatal("early deletion removed receipt")
	}
	*clock = clock.Add(31 * 24 * time.Hour)
	item, err = e.Delete(ctx, item)
	if err != nil || item.State != core.CleanupDeleted {
		t.Fatalf("expired deletion: %+v %v", item, err)
	}
	if _, err := os.Lstat(item.Destination); !os.IsNotExist(err) {
		t.Fatalf("expired receipt still exists: %v", err)
	}
}

func TestExpiryOfLargeReceiptDoesNotDependOnEstimateEntryLimit(t *testing.T) {
	e, root, clock := fixtureEngine(t)
	source := filepath.Join(root, "candidate")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"one", "two", "three", "four"} {
		if err := os.WriteFile(filepath.Join(source, name), []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	item := prepareFixture(t, e, source, core.Retention30Days)
	item, err := e.Quarantine(context.Background(), item)
	if err != nil {
		t.Fatal(err)
	}
	// Estimates may be unavailable for a large receipt, but the anchored
	// deletion verifier streams the entire tree and still enforces mounts.
	e.Collect.Limits.DeepSizeMaxEntries = 2
	*clock = clock.Add(31 * 24 * time.Hour)
	deleted, err := e.Delete(context.Background(), item)
	if err != nil || deleted.State != core.CleanupDeleted {
		t.Fatalf("valid expired receipt was trapped by estimate limit: %+v %v", deleted, err)
	}
	if _, err := os.Lstat(item.Destination); !os.IsNotExist(err) {
		t.Fatalf("receipt still exists after deletion: %v", err)
	}
}

func TestExpiryNeedsTimeAndFreshUnreferencedEvidence(t *testing.T) {
	e, root, clock := fixtureEngine(t)
	ctx := context.Background()
	source := filepath.Join(root, "candidate")
	if err := os.WriteFile(source, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	item := prepareFixture(t, e, source, core.Retention30Days)
	item, err := e.Quarantine(ctx, item)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Eligible(ctx, item); err == nil {
		t.Fatal("eligible before retention expiry")
	}
	*clock = clock.Add(31 * 24 * time.Hour)
	if err := e.Eligible(ctx, item); err != nil {
		t.Fatalf("unchanged expired receipt rejected: %v", err)
	}
	if err := os.WriteFile(item.Destination, []byte("changed content"), 0600); err != nil {
		t.Fatal(err)
	}
	item, err = e.Delete(ctx, item)
	if err == nil || item.State != core.CleanupInvestigate {
		t.Fatalf("changed evidence must investigate: %+v %v", item, err)
	}
	if _, err := os.Lstat(item.Destination); err != nil {
		t.Fatal("changed receipt was deleted")
	}
	item, err = e.Restore(ctx, item)
	if err != nil || item.State != core.CleanupRestored {
		t.Fatalf("investigated item not restorable: %+v %v", item, err)
	}
	if raw, err := os.ReadFile(source); err != nil || string(raw) != "changed content" {
		t.Fatalf("restored changed contents: %q %v", raw, err)
	}
}

func TestExpiryRechecksOriginalNameAgainstChangedPolicy(t *testing.T) {
	e, root, clock := fixtureEngine(t)
	ctx := context.Background()
	source := filepath.Join(root, "candidate")
	if err := os.WriteFile(source, []byte("unchanged"), 0600); err != nil {
		t.Fatal(err)
	}
	item := prepareFixture(t, e, source, core.Retention30Days)
	item, err := e.Quarantine(ctx, item)
	if err != nil {
		t.Fatal(err)
	}
	*clock = clock.Add(31 * 24 * time.Hour)
	e.Policy.NamePatterns = []string{"candidate"}
	if err := e.Eligible(ctx, item); err == nil || !strings.Contains(err.Error(), "original source safety") {
		t.Fatalf("new protected name did not block deletion: %v", err)
	}
	if _, err := os.Lstat(item.Destination); err != nil {
		t.Fatal("receipt disappeared")
	}
}

func TestExpiryRefusesNewSourceReference(t *testing.T) {
	e, root, clock := fixtureEngine(t)
	ctx := context.Background()
	source := filepath.Join(root, "candidate")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	item := prepareFixture(t, e, source, core.Retention30Days)
	item, err := e.Quarantine(ctx, item)
	if err != nil {
		t.Fatal(err)
	}
	*clock = clock.Add(31 * 24 * time.Hour)
	units := e.Collect.ServiceSources.SystemdDirs[0]
	if err := os.WriteFile(filepath.Join(units, "new.service"), []byte("[Service]\nWorkingDirectory="+source+"\nExecStart=/bin/true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := e.Eligible(ctx, item); err == nil || !strings.Contains(err.Error(), "reference") {
		t.Fatalf("new reference did not block expiry: %v", err)
	}
}

func TestInvestigatedReceiptRechecksBeforeExpiryRetry(t *testing.T) {
	e, root, clock := fixtureEngine(t)
	ctx := context.Background()
	source := filepath.Join(root, "candidate")
	if err := os.WriteFile(source, []byte("unchanged"), 0600); err != nil {
		t.Fatal(err)
	}
	item := prepareFixture(t, e, source, core.Retention30Days)
	item, err := e.Quarantine(ctx, item)
	if err != nil {
		t.Fatal(err)
	}
	*clock = clock.Add(31 * 24 * time.Hour)
	unit := filepath.Join(e.Collect.ServiceSources.SystemdDirs[0], "new.service")
	if err := os.WriteFile(unit, []byte("[Service]\nWorkingDirectory="+source+"\nExecStart=/bin/true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	item, err = e.Delete(ctx, item)
	if err == nil || item.State != core.CleanupInvestigate {
		t.Fatalf("new reference did not investigate: %+v %v", item, err)
	}
	if _, err = e.Reconcile(ctx, item); err == nil {
		t.Fatal("unresolved reference left investigate")
	}
	if err := os.Remove(unit); err != nil {
		t.Fatal(err)
	}
	item, err = e.Reconcile(ctx, item)
	if err != nil || item.State != core.CleanupQuarantined {
		t.Fatalf("cleared reference did not revalidate: %+v %v", item, err)
	}
	item, err = e.Delete(ctx, item)
	if err != nil || item.State != core.CleanupDeleted {
		t.Fatalf("revalidated expiry did not delete: %+v %v", item, err)
	}
}

// The source's parent is usually a home directory that live services and
// processes always reference. Expiry judges only references at or under the
// source, and a directory a service recreated at the source path is a new
// object that neither blocks deletion nor is touched by it.
func TestExpiryIgnoresParentAndSiblingReferencesAndRecreatedSource(t *testing.T) {
	e, root, clock := fixtureEngine(t)
	ctx := context.Background()
	source := filepath.Join(root, "cache")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "blob"), []byte("regenerable"), 0600); err != nil {
		t.Fatal(err)
	}
	item := prepareFixture(t, e, source, core.Retention30Days)
	item, err := e.Quarantine(ctx, item)
	if err != nil {
		t.Fatal(err)
	}
	*clock = clock.Add(31 * 24 * time.Hour)
	sibling := filepath.Join(root, "service-home")
	if err := os.Mkdir(sibling, 0700); err != nil {
		t.Fatal(err)
	}
	units := e.Collect.ServiceSources.SystemdDirs[0]
	for name, dir := range map[string]string{"parent.service": root, "sibling.service": sibling} {
		unit := "[Service]\nWorkingDirectory=" + dir + "\nExecStart=/bin/true\n"
		if err := os.WriteFile(filepath.Join(units, name), []byte(unit), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "fresh"), []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}

	item, err = e.Delete(ctx, item)
	if err != nil || item.State != core.CleanupDeleted {
		t.Fatalf("expiry blocked by references outside the source: %+v %v", item, err)
	}
	if _, err := os.Lstat(item.Destination); !os.IsNotExist(err) {
		t.Fatalf("quarantined object still exists: %v", err)
	}
	if raw, err := os.ReadFile(filepath.Join(source, "fresh")); err != nil || string(raw) != "new" {
		t.Fatalf("recreated source was touched: %q %v", raw, err)
	}
}

// A reference into a recreated source may be waiting for the original
// content, so it still blocks deletion.
func TestExpiryRefusesReferenceBelowRecreatedSource(t *testing.T) {
	e, root, clock := fixtureEngine(t)
	ctx := context.Background()
	source := filepath.Join(root, "cache")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	item := prepareFixture(t, e, source, core.Retention30Days)
	item, err := e.Quarantine(ctx, item)
	if err != nil {
		t.Fatal(err)
	}
	*clock = clock.Add(31 * 24 * time.Hour)
	inner := filepath.Join(source, "tool")
	if err := os.MkdirAll(inner, 0700); err != nil {
		t.Fatal(err)
	}
	unit := "[Service]\nWorkingDirectory=" + inner + "\nExecStart=/bin/true\n"
	if err := os.WriteFile(filepath.Join(e.Collect.ServiceSources.SystemdDirs[0], "inner.service"), []byte(unit), 0600); err != nil {
		t.Fatal(err)
	}
	if err := e.Eligible(ctx, item); err == nil || !strings.Contains(err.Error(), "reference") {
		t.Fatalf("reference below the source did not block expiry: %v", err)
	}
}

// Expiry deletes the object before it journals the deletion. If that journal
// write fails (production: SQLITE_BUSY, #53) or the process dies in between,
// the receipt still says quarantined with nothing left to protect. Expiry
// records it as deleted rather than flagging it for investigation forever.
func TestExpiryRecordsAnAlreadyRemovedObjectAsDeleted(t *testing.T) {
	e, root, clock := fixtureEngine(t)
	ctx := context.Background()
	source := filepath.Join(root, "candidate")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	item := prepareFixture(t, e, source, core.Retention30Days)
	item, err := e.Quarantine(ctx, item)
	if err != nil {
		t.Fatal(err)
	}
	*clock = clock.Add(31 * 24 * time.Hour)
	// Expiry records its intent, then is interrupted after deleting.
	if err := writeDeletionMarker(item); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(item.Destination); err != nil {
		t.Fatal(err)
	}
	item, err = e.Delete(ctx, item)
	if err != nil || item.State != core.CleanupDeleted {
		t.Fatalf("expired receipt with its object already gone: %+v %v, want deleted", item.State, err)
	}
}

// The same receipt may already have been moved to investigate by a run
// before the fix; the retried expiry must settle it too.
func TestExpiryRetrySettlesAnInvestigatedReceiptWhoseObjectIsGone(t *testing.T) {
	e, root, clock := fixtureEngine(t)
	ctx := context.Background()
	source := filepath.Join(root, "candidate")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	item := prepareFixture(t, e, source, core.Retention30Days)
	item, err := e.Quarantine(ctx, item)
	if err != nil {
		t.Fatal(err)
	}
	*clock = clock.Add(31 * 24 * time.Hour)
	// Expiry records its intent, then is interrupted after deleting.
	if err := writeDeletionMarker(item); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(item.Destination); err != nil {
		t.Fatal(err)
	}
	item, _ = e.investigate(ctx, item, "open quarantined object: no such file or directory")
	item, err = e.Reconcile(ctx, item)
	if err != nil || item.State != core.CleanupQuarantined {
		t.Fatalf("retry of investigated receipt: %+v %v, want quarantined", item.State, err)
	}
	item, err = e.Delete(ctx, item)
	if err != nil || item.State != core.CleanupDeleted {
		t.Fatalf("expiry after retry: %+v %v, want deleted", item.State, err)
	}
}

// A restore renames the object back and then journals it. Stopping between
// the two leaves the destination empty too, but the object is alive at its
// original path: that is a restore, never a deletion.
func TestExpiryTreatsAnUnjournaledRestoreAsRestoredNotDeleted(t *testing.T) {
	e, root, clock := fixtureEngine(t)
	ctx := context.Background()
	source := filepath.Join(root, "candidate")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	item := prepareFixture(t, e, source, core.Retention30Days)
	item, err := e.Quarantine(ctx, item)
	if err != nil {
		t.Fatal(err)
	}
	*clock = clock.Add(31 * 24 * time.Hour)
	if err := os.Rename(item.Destination, source); err != nil {
		t.Fatal(err)
	}
	item, err = e.Delete(ctx, item)
	if err != nil || item.State != core.CleanupRestored {
		t.Fatalf("unjournaled restore: %+v %v, want restored", item.State, err)
	}
	if _, err := os.Stat(source); err != nil {
		t.Fatalf("restored object is gone: %v", err)
	}
}

// expiredGoneFixture quarantines a directory, expires it, and returns the
// receipt with its object removed from quarantine.
func expiredGoneFixture(t *testing.T) (*Engine, core.CleanupItem, string) {
	t.Helper()
	e, root, clock := fixtureEngine(t)
	source := filepath.Join(root, "candidate")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	item := prepareFixture(t, e, source, core.Retention30Days)
	item, err := e.Quarantine(context.Background(), item)
	if err != nil {
		t.Fatal(err)
	}
	*clock = clock.Add(31 * 24 * time.Hour)
	return e, item, source
}

// A missing object alone is not proof of deletion: if the whole receipt
// directory was moved, the object may have moved with it. Expiry must keep
// the receipt investigable instead of journaling it as deleted.
func TestExpiryDoesNotRecordDeletedWhenTheReceiptDirectoryMoved(t *testing.T) {
	e, item, _ := expiredGoneFixture(t)
	receipt := filepath.Dir(item.Destination)
	if err := os.Rename(receipt, receipt+".moved"); err != nil {
		t.Fatal(err)
	}
	item, _ = e.Delete(context.Background(), item)
	if item.State == core.CleanupDeleted {
		t.Fatal("receipt recorded as deleted while its object may have moved with the receipt directory")
	}
	if _, err := os.Stat(filepath.Join(receipt+".moved", "item")); err != nil {
		t.Fatalf("moved object was touched: %v", err)
	}
}

// If the source cannot be inspected, a restore that stopped short cannot be
// ruled out, so the receipt must not be recorded as deleted.
func TestExpiryDoesNotRecordDeletedWhenTheSourceCannotBeInspected(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory permissions")
	}
	e, item, source := expiredGoneFixture(t)
	// Expiry records its intent, then is interrupted after deleting.
	if err := writeDeletionMarker(item); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(item.Destination); err != nil {
		t.Fatal(err)
	}
	parent := filepath.Dir(source)
	if err := os.Chmod(parent, 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(parent, 0o700)
	item, _ = e.Delete(context.Background(), item)
	if item.State == core.CleanupDeleted {
		t.Fatal("receipt recorded as deleted although the source could not be inspected")
	}
}

// The preview must report what the confirmed run will do: an absent object
// is settled, not a refusal.
func TestExpiryPreviewAcceptsAnAbsentObject(t *testing.T) {
	e, item, _ := expiredGoneFixture(t)
	// Expiry records its intent, then is interrupted after deleting.
	if err := writeDeletionMarker(item); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(item.Destination); err != nil {
		t.Fatal(err)
	}
	if err := e.ExpiryPreview(context.Background(), item); err != nil {
		t.Fatalf("preview refused a receipt the confirmed expiry settles: %v", err)
	}
	item, err := e.Delete(context.Background(), item)
	if err != nil || item.State != core.CleanupDeleted {
		t.Fatalf("confirmed expiry: %+v %v, want deleted", item.State, err)
	}
}

// A receipt directory replaced by one that still holds a manifest is not
// proof that expiry deleted the object: without this receipt's deletion
// marker, the object may still exist in the moved original directory.
func TestExpiryDoesNotRecordDeletedWhenTheReceiptDirectoryWasReplaced(t *testing.T) {
	e, item, _ := expiredGoneFixture(t)
	receipt := filepath.Dir(item.Destination)
	manifest, err := os.ReadFile(filepath.Join(receipt, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(receipt, receipt+".moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(receipt, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(receipt, "manifest.json"), manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	item, _ = e.Delete(context.Background(), item)
	if item.State == core.CleanupDeleted {
		t.Fatal("receipt recorded as deleted while its object still exists in the moved receipt directory")
	}
	if _, err := os.Stat(filepath.Join(receipt+".moved", "item")); err != nil {
		t.Fatalf("moved object was touched: %v", err)
	}
}

// An investigated receipt's preview must apply retention like the confirmed
// retry does, even when its object is already gone: an unexpired receipt is
// not previewed as deletable.
func TestRetryPreviewAppliesRetention(t *testing.T) {
	e, root, clock := fixtureEngine(t)
	ctx := context.Background()
	source := filepath.Join(root, "candidate")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	item := prepareFixture(t, e, source, core.Retention30Days)
	item, err := e.Quarantine(ctx, item)
	if err != nil {
		t.Fatal(err)
	}
	item, _ = e.investigate(ctx, item, "fixture")
	// With the object gone, settling skips the expiry guards, which is where
	// retention used to be checked.
	if err := writeDeletionMarker(item); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(item.Destination); err != nil {
		t.Fatal(err)
	}
	if err := e.RetryPreview(ctx, item); err == nil {
		t.Fatal("preview accepted an investigated receipt whose retention has not expired")
	}
	*clock = clock.Add(31 * 24 * time.Hour)
	if err := e.RetryPreview(ctx, item); err != nil {
		t.Fatalf("preview refused an expired receipt whose object expiry already deleted: %v", err)
	}
}

// Re-review of #60: a receipt directory swapped between eligibility and the
// marker write. The marker is written through the directory that actually
// holds the object, so it is refused in a replacement directory, and a
// marker copied into one does not match that directory's identity.
func TestDeletionMarkerIsBoundToTheOriginalReceiptDirectory(t *testing.T) {
	e, item, _ := expiredGoneFixture(t)
	receipt := filepath.Dir(item.Destination)
	if err := writeDeletionMarker(item); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(receipt, receipt+".moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(receipt, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeDeletionMarker(item); err == nil {
		t.Fatal("marker written into a replacement directory that does not hold the object")
	}
	for _, name := range []string{"manifest.json", "deleting"} {
		raw, err := os.ReadFile(filepath.Join(receipt+".moved", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(receipt, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	item, _ = e.Delete(context.Background(), item)
	if item.State == core.CleanupDeleted {
		t.Fatal("receipt recorded as deleted from a replacement directory with a copied marker")
	}
	if _, err := os.Stat(filepath.Join(receipt+".moved", "item")); err != nil {
		t.Fatalf("moved object was touched: %v", err)
	}
}

// Live hetzner2 2026-12-14 (#344): a refused revalidation left a prepared
// receipt holding the source, and a later Prepare failed with a raw UNIQUE
// constraint error after already creating an empty receipt directory.
func TestRefusedRevalidationClosesPreparedAndCollisionNamesHolder(t *testing.T) {
	e, root, _ := fixtureEngine(t)
	ctx := context.Background()
	source := filepath.Join(root, "cache")
	if err := os.WriteFile(source, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	first := prepareFixture(t, e, source, core.Retention30Days)

	// Refuse revalidation by protecting the source before Quarantine runs.
	e.Policy.ProtectedPaths = append(e.Policy.ProtectedPaths, source)
	closed, err := e.Quarantine(ctx, first)
	if !IsRefusal(err) {
		t.Fatalf("expected refusal from Quarantine, got %v", err)
	}
	if closed.State != core.CleanupRestored {
		t.Fatalf("refused unmoved receipt stayed %s, want restored", closed.State)
	}
	if _, err := os.Stat(source); err != nil {
		t.Fatalf("refused source did not stay in place: %v", err)
	}

	// Because the refused receipt closed, a fresh Prepare on the same source
	// succeeds once the protection is lifted.
	e.Policy.ProtectedPaths = e.Policy.ProtectedPaths[:len(e.Policy.ProtectedPaths)-1]
	entry, err := e.recollect(ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	act := first.Action
	act.ID, act.PlanID, act.CreatedAt = "action-2", "plan-2", e.now()
	act.FilesystemID, act.Fingerprint = entry.FilesystemID, entry.Fingerprint
	second, err := e.Prepare(ctx, core.CleanupItem{
		CleanupID: "cleanup-2", PlanID: act.PlanID, ActionID: act.ID,
		Source: source, Entry: entry, Action: act,
	})
	if err != nil || second.State != core.CleanupPrepared {
		t.Fatalf("re-prepare after closed refusal failed: %+v %v", second, err)
	}

	// While second is still active, a third Prepare must name the holding
	// receipt and the restore command, and leave no empty receipt directory.
	act3 := act
	act3.ID, act3.PlanID = "action-3", "plan-3"
	_, err = e.Prepare(ctx, core.CleanupItem{
		CleanupID: "cleanup-3", PlanID: act3.PlanID, ActionID: act3.ID,
		Source: source, Entry: entry, Action: act3,
	})
	if err == nil || !strings.Contains(err.Error(), "cleanup-2/action-2") || !strings.Contains(err.Error(), "restore --confirm cleanup-2 "+source) {
		t.Fatalf("collision error = %v, want holding receipt and restore command", err)
	}
	if _, statErr := os.Lstat(filepath.Join(e.QuarantineDir, "cleanup-3")); !os.IsNotExist(statErr) {
		t.Fatalf("failed Prepare left receipt directory behind: %v", statErr)
	}

	// Valid path: second still quarantines normally.
	moved, err := e.Quarantine(ctx, second)
	if err != nil || moved.State != core.CleanupQuarantined {
		t.Fatalf("valid quarantine failed: %+v %v", moved, err)
	}

	// A new object at the source of a quarantined holder: restore would
	// refuse the occupied original, so no restore command is advised (#381).
	if err := os.WriteFile(source, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if entry, err = e.recollect(ctx, source); err != nil {
		t.Fatal(err)
	}
	act3.FilesystemID, act3.Fingerprint = entry.FilesystemID, entry.Fingerprint
	_, err = e.Prepare(ctx, core.CleanupItem{
		CleanupID: "cleanup-3", PlanID: act3.PlanID, ActionID: act3.ID,
		Source: source, Entry: entry, Action: act3,
	})
	if err == nil || !strings.Contains(err.Error(), "must expire first") || strings.Contains(err.Error(), "--confirm") {
		t.Fatalf("collision with a quarantined holder = %v", err)
	}
}

// #380: a source replaced while it is revalidated is a refusal, which a
// scheduled cycle survives, and its receipt is recorded for investigation.
func TestSourceReplacedDuringRevalidationIsARefusal(t *testing.T) {
	e, root, _ := fixtureEngine(t)
	source := filepath.Join(root, "cache")
	if err := os.WriteFile(source, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	item := prepareFixture(t, e, source, core.Retention30Days)
	if err := os.WriteFile(source+".new", []byte("saved again"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(source+".new", source); err != nil {
		t.Fatal(err)
	}
	item, err := e.Quarantine(context.Background(), item)
	if !IsRefusal(err) || item.State != core.CleanupInvestigate {
		t.Fatalf("state %s, error %v; want a refusal under investigation", item.State, err)
	}
	if data, err := os.ReadFile(source); err != nil || string(data) != "saved again" {
		t.Fatalf("replacement touched: %q %v", data, err)
	}
}

// #391: a deferral promises a retry, which a receipt under investigation
// prevents, so a deferral whose source was replaced is a failure.
func TestDeferralOfAReplacedSourceIsAFailure(t *testing.T) {
	e, root, _ := fixtureEngine(t)
	source := filepath.Join(root, "cache")
	if err := os.WriteFile(source, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	item := prepareFixture(t, e, source, core.Retention30Days)
	if err := os.WriteFile(source+".new", []byte("saved again"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(source+".new", source); err != nil {
		t.Fatal(err)
	}
	item, err := e.closeUnmovedPrepared(context.Background(), item, fmt.Errorf("verify: %w", collect.ErrArchiveVerifyDeferred))
	if err == nil || errors.Is(err, collect.ErrArchiveVerifyDeferred) || IsRefusal(err) || item.State != core.CleanupInvestigate {
		t.Fatalf("state %s, error %v; want a hard failure under investigation", item.State, err)
	}
}

// A receipt directory that cannot be created journals nothing: the source is
// not held, and the same receipt id can be prepared later (#377).
func TestFailedReceiptDirectoryReleasesTheSource(t *testing.T) {
	e, root, _ := fixtureEngine(t)
	ctx := context.Background()
	source := filepath.Join(root, "candidate")
	if err := os.WriteFile(source, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	entry, err := e.recollect(ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(e.QuarantineDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "gone"), filepath.Join(e.QuarantineDir, "cleanup-blocked")); err != nil {
		t.Fatal(err)
	}
	act := core.Action{ID: "action-1", PlanID: "plan-1", Path: source, Kind: core.ActionQuarantine, Status: core.ActionPending,
		Retention: core.Retention30Days, FilesystemID: entry.FilesystemID, Fingerprint: entry.Fingerprint, CreatedAt: e.now()}
	attempt := core.CleanupItem{CleanupID: "cleanup-blocked", PlanID: act.PlanID, ActionID: act.ID, Source: source, Entry: entry, Action: act}
	if item, err := e.Prepare(ctx, attempt); err == nil {
		t.Fatalf("blocked receipt directory: state %s, no error", item.State)
	}
	if items, err := e.Items(ctx, attempt.CleanupID); err != nil || len(items) != 0 {
		t.Fatalf("a receipt without a directory was journaled: %+v %v", items, err)
	}
	if _, err := os.Lstat(source); err != nil {
		t.Fatalf("source did not stay in place: %v", err)
	}
	if err := os.Remove(filepath.Join(e.QuarantineDir, "cleanup-blocked")); err != nil {
		t.Fatal(err)
	}
	if item, err := e.Prepare(ctx, attempt); err != nil || item.State != core.CleanupPrepared {
		t.Fatalf("source still held after a failed prepare: %+v %v", item, err)
	}
}
