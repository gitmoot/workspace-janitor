//go:build linux

package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gitmoot/workspace-janitor/internal/config"
	"github.com/gitmoot/workspace-janitor/internal/core"
	"github.com/gitmoot/workspace-janitor/internal/store"
)

func TestExpiryTidiesOldDeletedReceiptsWithoutFailingOnForeignFile(t *testing.T) {
	f := newFixture(t)
	_, _, receipt := quarantinedCache(t, f)
	paths, err := config.ResolvePaths(config.MapLookup(f.env), config.Overrides{})
	if err != nil {
		t.Fatal(err)
	}

	// Simulate an old pre-#405 deleted receipt: mark it deleted in SQLite while
	// leaving manifest.json and deleting on disk.
	receiptDir := filepath.Dir(receipt.Destination)
	if err := os.RemoveAll(receipt.Destination); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(receiptDir, "deleting"), []byte("marker\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := store.OpenExisting(context.Background(), paths.DatabaseFile)
	if err != nil {
		t.Fatal(err)
	}
	receipt.State = core.CleanupDeleted
	receipt.UpdatedAt = receipt.UpdatedAt.Add(time.Second)
	if err := db.Write(context.Background(), func(tx *store.Tx) error {
		return tx.UpdateCleanup(context.Background(), receipt, core.CleanupQuarantined)
	}); err != nil {
		db.Close()
		t.Fatal(err)
	}
	db.Close()

	// Dry-run expiry must not remove anything.
	if _, stderr, code := f.run(t, "apply", "--expire", "--dry-run=true"); code != ExitOK {
		t.Fatalf("dry-run expiry: %d %s", code, stderr)
	}
	if _, err := os.Lstat(receiptDir); err != nil {
		t.Fatalf("dry-run expiry removed receiptDir: %v", err)
	}

	// Place a foreign file first: confirmed expiry must still succeed, warn, and keep everything.
	foreign := filepath.Join(receiptDir, "foreign.txt")
	if err := os.WriteFile(foreign, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, stderr, code := f.run(t, "--format", "json", "apply", "--expire", "--dry-run=false", "--confirm")
	if code != ExitOK {
		t.Fatalf("confirmed expiry failed on tidy warning: %d %s %s", code, stderr, out)
	}
	var env struct {
		Data cleanupReport `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("decode expiry report: %v\n%s", err, out)
	}
	if env.Data.Tidy == nil || env.Data.Tidy.Failed != 1 || len(env.Data.Tidy.Warnings) != 1 || env.Data.Tidy.Removed != 0 {
		t.Fatalf("tidy report with foreign file = %+v", env.Data.Tidy)
	}
	if _, err := os.Lstat(filepath.Join(receiptDir, "manifest.json")); err != nil {
		t.Fatalf("manifest.json was removed despite foreign file: %v", err)
	}

	// Remove the foreign file and run confirmed expiry again: now receipt and empty batch dir go.
	if err := os.Remove(foreign); err != nil {
		t.Fatal(err)
	}
	out, stderr, code = f.run(t, "--format", "json", "apply", "--expire", "--dry-run=false", "--confirm")
	if code != ExitOK {
		t.Fatalf("confirmed expiry after removing foreign file: %d %s %s", code, stderr, out)
	}
	env.Data = cleanupReport{}
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("decode second expiry report: %v\n%s", err, out)
	}
	if env.Data.Tidy == nil || env.Data.Tidy.Removed != 1 || env.Data.Tidy.RemovedBatches != 1 || env.Data.Tidy.Failed != 0 {
		t.Fatalf("tidy report after cleanup = %+v", env.Data.Tidy)
	}
	if _, err := os.Lstat(filepath.Dir(receiptDir)); !os.IsNotExist(err) {
		t.Fatalf("empty batch directory still exists: %v", err)
	}
}
