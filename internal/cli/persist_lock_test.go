package cli

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gitmoot/workspace-janitor/internal/config"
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
	trimErr, err := persistScan(ctx, db, scan("new", now), nil, strings.Repeat("a", 64), false, store.HistoryRetention{KeepRecent: 2})
	if err != nil {
		t.Fatalf("persistScan failed after storing scan: %v", err)
	}
	if trimErr == nil || !strings.Contains(trimErr.Error(), "refused old-1") {
		t.Fatalf("persistScan trimErr = %v, want the refused trim", trimErr)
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

// #361: once a scan is stored, history trimming is best effort. If a trim
// fails or the watcher is stopped while history is trimming, reconcileWatch
// still reports the new path so a restart does not find it already in the
// prior scan and never report it.
func TestWatchReportsNewPathWhenTrimFailsOrStopsAfterCommit(t *testing.T) {
	for _, tc := range []struct {
		name           string
		refuseTrim     bool
		stopAfterStore bool
		lockAfterStore bool
		wantStderr     string
		wantOld0Gone   bool
	}{
		{name: "trim_fails_after_commit", refuseTrim: true, wantStderr: "refused old-0"},
		{name: "stopped_after_commit", stopAfterStore: true},
		{name: "stopped_while_another_writer_holds_the_lock", stopAfterStore: true, lockAfterStore: true},
		{name: "normal_trim_succeeds", wantOld0Gone: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			root := filepath.Join(f.home, "workspace")
			if err := os.MkdirAll(root, 0o700); err != nil {
				t.Fatal(err)
			}
			f.writePolicy(t, "roots:\n  - path: "+root+
				"\ncollectors:\n  git: false\n  processes: false\n  services: false\n"+
				"prevention:\n  min_free_percent: 0\n  min_free_bytes: 0\n  capacity_interval: 1m\n"+
				"  targets:\n    - path: "+root+"\n      target_free_bytes: 1\n      reserve_free_bytes: 0\n      recovery_margin_bytes: 0\n"+
				"  history:\n    keep_recent: 2\n    keep_days: 0\n")

			// Seed a baseline scan so the new directory is new_since_prior_scan,
			// plus older scans eligible for trimming.
			if _, stderr, code := f.run(t, "scan"); code != ExitOK {
				t.Fatalf("baseline scan exited %d: %s", code, stderr)
			}
			var stdout, stderr bytes.Buffer
			e := &env{opts: &globalOpts{format: "json"}, stdout: &stdout, stderr: &stderr, lookup: config.MapLookup(f.env)}
			paths, err := e.resolvePaths()
			if err != nil {
				t.Fatal(err)
			}
			policy, err := e.loadPolicy(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			db, err := store.Open(context.Background(), paths.DatabaseFile)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			if err := db.Write(context.Background(), func(tx *store.Tx) error {
				for i := range 4 {
					at := now.AddDate(0, 0, i-20)
					s := core.Scan{ID: fmt.Sprintf("old-%d", i), ContractVersion: core.ContractVersion,
						Roots: []string{root}, Status: core.ScanCompleted, StartedAt: at, FinishedAt: &at}
					if err := tx.CreateScan(context.Background(), s); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				db.Close()
				t.Fatal(err)
			}
			db.Close()

			if tc.refuseTrim {
				raw, err := sql.Open("sqlite", paths.DatabaseFile)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := raw.Exec(`CREATE TRIGGER refuse BEFORE DELETE ON scans WHEN old.id = 'old-0'
					BEGIN SELECT RAISE(ABORT, 'refused old-0'); END`); err != nil {
					raw.Close()
					t.Fatal(err)
				}
				raw.Close()
			}

			proj := filepath.Join(root, "new-proj")
			if err := os.Mkdir(proj, 0o700); err != nil {
				t.Fatal(err)
			}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			reported := make(chan struct{})
			if tc.stopAfterStore {
				// Cancel as soon as the 6th scan (1 baseline + 4 old + 1 new) is
				// committed, while TrimHistory is still in its 250ms trimPause.
				stopDone := make(chan struct{})
				defer func() {
					cancel()
					close(reported)
					<-stopDone
				}()
				go func() {
					defer close(stopDone)
					raw, err := sql.Open("sqlite", paths.DatabaseFile)
					if err != nil {
						return
					}
					defer raw.Close()
					tick := time.NewTicker(5 * time.Millisecond)
					defer tick.Stop()
					for {
						select {
						case <-ctx.Done():
							return
						case <-tick.C:
							var n int
							if raw.QueryRow(`SELECT COUNT(*) FROM scans`).Scan(&n) == nil && n >= 6 {
								if tc.lockAfterStore {
									raw.SetMaxOpenConns(1)
									if _, err := raw.Exec("PRAGMA busy_timeout = 10000; BEGIN IMMEDIATE"); err != nil {
										t.Errorf("take the write lock: %v", err)
									}
									defer raw.Exec("ROLLBACK")
								}
								cancel()
								if tc.lockAfterStore {
									<-reported
								}
								return
							}
						}
					}
				}()
			}

			started := time.Now()
			if err := reconcileWatch(ctx, e, paths, policy, watchScan{
				reason:  "change",
				changed: map[string]bool{proj: true},
			}); err != nil {
				t.Fatalf("reconcileWatch returned error: %v (stderr: %s)", err, stderr.String())
			}
			// A write that ignored the stop would wait two minutes.
			if took := time.Since(started); took > time.Minute {
				t.Fatalf("a stopped reconcile took %s", took)
			}
			if tc.stopAfterStore && ctx.Err() == nil {
				t.Fatalf("fixture: context was not cancelled before reconcileWatch finished")
			}

			var report watchReport
			if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &report); err != nil {
				t.Fatalf("decode watch report %q: %v", stdout.String(), err)
			}
			gotProj := slices.ContainsFunc(report.Paths, func(g watchGuidance) bool {
				return g.Path == proj && g.New
			})
			if !gotProj {
				t.Fatalf("report omitted new path %s: %+v", proj, report.Paths)
			}
			if tc.wantStderr != "" && !strings.Contains(stderr.String(), tc.wantStderr) {
				t.Fatalf("stderr = %q, want %q", stderr.String(), tc.wantStderr)
			}
			if tc.wantStderr == "" && !tc.stopAfterStore && stderr.Len() != 0 {
				t.Fatalf("unexpected stderr on clean trim: %q", stderr.String())
			}
			if tc.wantOld0Gone {
				checkDB, err := store.OpenReadOnly(context.Background(), paths.DatabaseFile)
				if err != nil {
					t.Fatal(err)
				}
				defer checkDB.Close()
				err = checkDB.Read(context.Background(), func(tx *store.Tx) error {
					_, err := tx.Scan(context.Background(), "old-0")
					return err
				})
				if !errors.Is(err, store.ErrNotFound) {
					t.Fatalf("old-0 scan err = %v, want ErrNotFound", err)
				}
			}
		})
	}
}
