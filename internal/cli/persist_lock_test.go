package cli

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gitmoot/workspace-janitor/internal/core"
	"github.com/gitmoot/workspace-janitor/internal/store"
)

// dev2306 2026-12-23: a persisted scan and the two old scans it trimmed
// shared one write transaction of up to a minute. The capacity sampler waited
// for it, its sample expired, and running reviews were cancelled. The new
// scan and each trimmed scan are separate commits: when deleting the second
// old scan fails, the new scan is stored and the first old one is gone.
func TestPersistedScanAndEachTrimAreSeparateCommits(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "janitor.db")
	db, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	scan := func(id string, at time.Time) core.Scan {
		return core.Scan{ID: id, ContractVersion: core.ContractVersion, Roots: []string{"/repos"},
			Status: core.ScanCompleted, StartedAt: at, FinishedAt: &at}
	}
	now := time.Now().UTC()
	if err := db.Write(ctx, func(tx *store.Tx) error {
		for i := range 6 {
			if err := tx.CreateScan(ctx, scan(fmt.Sprintf("old-%d", i), now.AddDate(0, 0, i-20))); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`CREATE TRIGGER refuse BEFORE DELETE ON scans WHEN old.id = 'old-1'
		BEGIN SELECT RAISE(ABORT, 'refused old-1'); END`); err != nil {
		t.Fatal(err)
	}
	err = persistScan(ctx, db, scan("new", now), nil, strings.Repeat("a", 64), false, store.HistoryRetention{KeepRecent: 2})
	if err == nil || !strings.Contains(err.Error(), "refused old-1") {
		t.Fatalf("persistScan = %v, want the refused trim", err)
	}
	for id, want := range map[string]bool{"new": true, "old-0": false, "old-1": true, "old-2": true} {
		err := db.Read(ctx, func(tx *store.Tx) error { _, err := tx.Scan(ctx, id); return err })
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			t.Fatal(err)
		}
		if got := err == nil; got != want {
			t.Errorf("scan %s stored = %v, want %v", id, got, want)
		}
	}
}
