package cli

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gitmoot/workspace-janitor/internal/config"
	"github.com/gitmoot/workspace-janitor/internal/core"
	"github.com/gitmoot/workspace-janitor/internal/store"
)

// #385: when the claim of a second volume fails, the first one's cooldown must
// not have started: its alert was never printed.
func TestDiskAlertFailedClaimStartsNoCooldown(t *testing.T) {
	f := newFixture(t)
	root := filepath.Join(f.home, "workspace")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	shm, err := os.MkdirTemp("/dev/shm", "janitor-test-")
	if err != nil {
		t.Skipf("no second filesystem: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(shm) })
	first, err := measureDisk(root)
	if err != nil {
		t.Fatal(err)
	}
	second, err := measureDisk(shm)
	if err != nil {
		t.Fatal(err)
	}
	if first.Device == second.Device {
		t.Skip("both roots are on one filesystem")
	}
	f.writePolicy(t, "roots:\n  - path: "+root+"\n  - path: "+shm+
		"\ncollectors:\n  git: false\n  processes: false\n  services: false\n"+
		"prevention:\n  min_free_bytes: 1152921504606846976\n  min_free_percent: 0\n  alert_interval: 24h\n")
	if _, stderr, code := f.run(t, "scan"); code != ExitOK {
		t.Fatalf("scan exited %d: %s", code, stderr)
	}
	ctx := context.Background()
	e := &env{opts: &globalOpts{}, stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}, lookup: config.MapLookup(f.env)}
	paths, err := e.resolvePaths()
	if err != nil {
		t.Fatal(err)
	}
	policy, err := e.loadPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.OpenReadOnly(ctx, paths.DatabaseFile)
	if err != nil {
		t.Fatal(err)
	}
	var scan core.Scan
	err = db.Read(ctx, func(tx *store.Tx) error {
		var err error
		scan, err = tx.LatestScan(ctx, core.ScanCompleted)
		return err
	})
	db.Close()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", paths.DatabaseFile)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`CREATE TRIGGER refuse BEFORE INSERT ON disk_alerts
		WHEN (SELECT COUNT(*) FROM disk_alerts) > 0
		BEGIN SELECT RAISE(ABORT, 'refused second'); END`); err != nil {
		t.Fatal(err)
	}
	if alerts, err := reportDiskPressure(ctx, policy, paths, scan.ID, time.Now().UTC()); err == nil {
		t.Fatalf("second claim did not fail: %+v", alerts)
	}
	if _, err := raw.Exec(`DROP TRIGGER refuse`); err != nil {
		t.Fatal(err)
	}
	alerts, err := reportDiskPressure(ctx, policy, paths, scan.ID, time.Now().UTC())
	if err != nil || len(alerts) != 2 {
		t.Fatalf("want both alerts after the failure, got %d: %v", len(alerts), err)
	}
}
