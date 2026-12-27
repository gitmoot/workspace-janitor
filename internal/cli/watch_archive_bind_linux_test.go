//go:build linux

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gitmoot/workspace-janitor/internal/collect"
	"github.com/gitmoot/workspace-janitor/internal/config"
	"github.com/gitmoot/workspace-janitor/internal/core"
	"github.com/gitmoot/workspace-janitor/internal/store"
)

// dev2306 2026-12-26: every watcher scan bound the archived workspaces, which
// walks all inventory roots for dependents: gigabytes read four times an hour
// for scans nothing acts on. A watcher scan binds none and leaves them
// protected; the next ordinary scan still proposes them.
func TestWatchScanBindsNoArchive(t *testing.T) {
	x := newFleetStateFixture(t)
	path := filepath.Join(x.state, "old-0")
	x.folder(t, path, 20*24*time.Hour, map[string]string{"log.txt": "x"})
	x.policy(t)
	if item := x.item(t, x.categories(t, false), path); item.Status != categoryArchived {
		t.Fatalf("not archived: %+v", item)
	}
	ctx := context.Background()
	var stdout, stderr bytes.Buffer
	e := &env{opts: &globalOpts{format: "json"}, stdout: &stdout, stderr: &stderr, lookup: config.MapLookup(x.env)}
	paths, err := e.resolvePaths()
	if err != nil {
		t.Fatal(err)
	}
	policy, err := e.loadPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	policy.Prevention.MinFreePercent = 0 // no alert before the one below
	binds := 0
	collect.BeforeWorkspaceArchiveBind = func() { binds++ }
	defer func() { collect.BeforeWorkspaceArchiveBind = nil }()
	if err := reconcileWatch(ctx, e, paths, policy, watchScan{reason: "startup", overflow: true}); err != nil {
		t.Fatalf("%v: %s", err, stderr.String())
	}
	if binds != 0 {
		t.Errorf("the watcher scan bound %d archive(s)", binds)
	}
	db, err := store.OpenReadOnly(ctx, paths.DatabaseFile)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var scan core.Scan
	if err := db.Read(ctx, func(tx *store.Tx) error {
		var err error
		scan, err = tx.LatestScan(ctx, core.ScanCompleted)
		if err != nil {
			return err
		}
		entries, err := tx.Entries(ctx, scan.ID)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if entry.Path != path {
				continue
			}
			if entry.WorkspaceArchive != nil || !entry.Protected() {
				return fmt.Errorf("archived folder is not protected in the watcher scan: %+v", entry)
			}
			return nil
		}
		return errors.New("archived folder missing from the watcher scan")
	}); err != nil {
		t.Error(err)
	}
	if _, err := os.Lstat(path); err != nil {
		t.Fatal(err)
	}
	// The folder may be reclaimable, so an alert must not call it protected
	// (#389).
	policy.Prevention.MinFreeBytes = 1 << 60
	alerts, err := reportDiskPressure(ctx, policy, paths, scan.ID, time.Now().UTC())
	if err != nil || len(alerts) == 0 {
		t.Fatalf("no disk alert: %+v %v", alerts, err)
	}
	for _, alert := range alerts {
		if alert.UnknownBytes == nil || *alert.UnknownBytes == 0 {
			summary, _ := json.Marshal(alert)
			t.Errorf("unbound archive is not counted as unknown: %s", summary)
		}
	}
	// A plan of this scan would silently keep the folder.
	for _, args := range [][]string{{"plan", "--no-jev"}, {"plan", "--no-jev", "--scan", scan.ID}} {
		if out, stderr, code := x.run(t, args...); code == ExitOK || !strings.Contains(stderr+out, "janitor scan") {
			t.Errorf("%v of a watcher scan exited %d: %s%s", args, code, stderr, out)
		}
	}
	x.source = path
	if _, action := x.action(t, path); action.Kind != core.ActionQuarantine {
		t.Errorf("an ordinary scan no longer proposes the folder: %+v", action)
	}
	if binds == 0 {
		t.Error("the ordinary scan bound no archive")
	}
}
