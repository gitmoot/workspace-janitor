//go:build linux

package action

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gitmoot/workspace-janitor/internal/core"
)

type allowArtifactGuard struct{}

func (allowArtifactGuard) Eligible(context.Context, core.CleanupItem) error { return nil }

func prepareNamedFixture(t *testing.T, e *Engine, cleanupID, actionID, source string, retention core.Retention) core.CleanupItem {
	t.Helper()
	ctx := context.Background()
	entry, err := e.recollect(ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	act := core.Action{
		ID: actionID, PlanID: "plan-1", Path: source, Kind: core.ActionQuarantine,
		Status: core.ActionPending, Retention: retention, FilesystemID: entry.FilesystemID,
		CreatedAt: e.now(), Fingerprint: entry.Fingerprint,
	}
	item, err := e.Prepare(ctx, core.CleanupItem{
		CleanupID: cleanupID, PlanID: act.PlanID, ActionID: act.ID,
		Source: source, Entry: entry, Action: act,
	})
	if err != nil {
		t.Fatal(err)
	}
	return item
}

// seedOldDeleted creates a CleanupDeleted row whose receipt directory was
// left behind on disk (manifest.json + deleting), matching pre-#405 state.
func seedOldDeleted(t *testing.T, e *Engine, cleanupID, actionID, source string) core.CleanupItem {
	t.Helper()
	ctx := context.Background()
	if err := os.WriteFile(source, []byte("old-payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	item := prepareNamedFixture(t, e, cleanupID, actionID, source, core.RetentionNone)
	var err error
	if item, err = e.Quarantine(ctx, item); err != nil {
		t.Fatal(err)
	}
	if err := writeDeletionMarker(item); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(item.Destination); err != nil {
		t.Fatal(err)
	}
	item.State, item.UpdatedAt = core.CleanupDeleted, e.now().Add(time.Second)
	if err := e.update(ctx, item, core.CleanupQuarantined); err != nil {
		t.Fatal(err)
	}
	return item
}

// tidyAll runs one unbounded-enough pass, as expiry does after its deletions.
func tidyAll(t *testing.T, e *Engine) {
	t.Helper()
	if report := e.TidyDeletedReceipts(context.Background(), "", 100); report.Failed != 0 || report.More {
		t.Fatalf("tidy report = %+v", report)
	}
}

func TestDeleteRemovesReceiptDirectoryAndEmptyBatch(t *testing.T) {
	e, root, clock := fixtureEngine(t)
	ctx := context.Background()
	src1 := filepath.Join(root, "cache-1")
	src2 := filepath.Join(root, "cache-2")
	for _, p := range []string{src1, src2} {
		if err := os.WriteFile(p, []byte("payload"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	item1 := prepareNamedFixture(t, e, "cleanup-batch", "action-1", src1, core.RetentionNone)
	item2 := prepareNamedFixture(t, e, "cleanup-batch", "action-2", src2, core.RetentionNone)
	var err error
	if item1, err = e.Quarantine(ctx, item1); err != nil {
		t.Fatal(err)
	}
	if item2, err = e.Quarantine(ctx, item2); err != nil {
		t.Fatal(err)
	}
	*clock = clock.Add(time.Minute)

	// Deleting the first item removes its receipt dir but keeps the batch dir for its sibling.
	item1, err = e.Delete(ctx, item1)
	if err != nil || item1.State != core.CleanupDeleted {
		t.Fatalf("delete item1: %+v %v", item1.State, err)
	}
	tidyAll(t, e)
	receipt1 := filepath.Dir(item1.Destination)
	batchDir := filepath.Dir(receipt1)
	if _, err := os.Lstat(receipt1); !os.IsNotExist(err) {
		t.Fatalf("receipt1 still exists after delete: %v", err)
	}
	if _, err := os.Lstat(batchDir); err != nil {
		t.Fatalf("batchDir should remain while sibling exists: %v", err)
	}

	// Deleting the second item removes its receipt dir and the now-empty batch dir.
	item2, err = e.Delete(ctx, item2)
	if err != nil || item2.State != core.CleanupDeleted {
		t.Fatalf("delete item2: %+v %v", item2.State, err)
	}
	tidyAll(t, e)
	receipt2 := filepath.Dir(item2.Destination)
	if _, err := os.Lstat(receipt2); !os.IsNotExist(err) {
		t.Fatalf("receipt2 still exists after delete: %v", err)
	}
	if _, err := os.Lstat(batchDir); !os.IsNotExist(err) {
		t.Fatalf("empty batchDir still exists after last delete: %v", err)
	}
}

func TestSettleAbsentRemovesReceiptDirectoryAfterCommit(t *testing.T) {
	e, item, _ := expiredGoneFixture(t)
	if err := writeDeletionMarker(item); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(item.Destination); err != nil {
		t.Fatal(err)
	}
	item, err := e.Delete(context.Background(), item)
	if err != nil || item.State != core.CleanupDeleted {
		t.Fatalf("settleAbsent delete: %+v %v", item.State, err)
	}
	tidyAll(t, e)
	receiptDir := filepath.Dir(item.Destination)
	batchDir := filepath.Dir(receiptDir)
	if _, err := os.Lstat(receiptDir); !os.IsNotExist(err) {
		t.Fatalf("receiptDir still exists after settleAbsent delete: %v", err)
	}
	if _, err := os.Lstat(batchDir); !os.IsNotExist(err) {
		t.Fatalf("empty batchDir still exists after settleAbsent delete: %v", err)
	}
}

func TestDeleteArtifactRemovesReceiptDirectoryAndEmptyBatch(t *testing.T) {
	e, root, clock := fixtureEngine(t)
	e.Artifacts = allowArtifactGuard{}
	ctx := context.Background()
	src := filepath.Join(root, "artifact.log")
	if err := os.WriteFile(src, []byte("log"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(src)
	if err != nil {
		t.Fatal(err)
	}
	id := filesystemID(info)
	entry := core.Entry{
		Path: src, Root: root, Kind: core.EntryKindFile, SizeBytes: info.Size(),
		FilesystemID: id, ObservedAt: e.now(),
	}
	act := core.Action{
		ID: "art-1", PlanID: "plan-art", Path: src, Kind: core.ActionQuarantine,
		Status: core.ActionPending, Retention: core.RetentionNone, FilesystemID: id,
		Rules: []string{ArtifactRulePrefix + "batch-1"}, CreatedAt: e.now(),
	}
	item := core.CleanupItem{
		CleanupID: "cleanup-artifacts", PlanID: act.PlanID, ActionID: act.ID,
		Source: src, Entry: entry, Action: act,
	}
	item, err = e.QuarantineArtifact(ctx, item, func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	*clock = clock.Add(time.Minute)
	item, err = e.Delete(ctx, item)
	if err != nil || item.State != core.CleanupDeleted {
		t.Fatalf("delete artifact: %+v %v", item.State, err)
	}
	tidyAll(t, e)
	receiptDir := filepath.Dir(item.Destination)
	batchDir := filepath.Dir(receiptDir)
	if _, err := os.Lstat(receiptDir); !os.IsNotExist(err) {
		t.Fatalf("artifact receiptDir still exists: %v", err)
	}
	if _, err := os.Lstat(batchDir); !os.IsNotExist(err) {
		t.Fatalf("artifact batchDir still exists: %v", err)
	}
}

func TestTidyDeletedReceiptsRemovesOldLeftoversAndRespectsBound(t *testing.T) {
	e, root, _ := fixtureEngine(t)
	ctx := context.Background()

	var receipts []string
	for i := 0; i < 5; i++ {
		cleanupID := "cleanup-old-a"
		if i >= 3 {
			cleanupID = "cleanup-old-b"
		}
		item := seedOldDeleted(t, e, cleanupID, fmt.Sprintf("act-%d", i), filepath.Join(root, fmt.Sprintf("old-%d", i)))
		receipts = append(receipts, filepath.Dir(item.Destination))
	}

	remaining := func() int {
		n := 0
		for _, r := range receipts {
			if _, err := os.Lstat(r); err == nil {
				n++
			}
		}
		return n
	}

	// Pass 1: bound 2 -> removes 2, reports More=true, 3 remain.
	r1 := e.TidyDeletedReceipts(ctx, "", 2)
	if r1.Checked != 2 || r1.Removed != 2 || r1.Failed != 0 || !r1.More {
		t.Fatalf("pass 1 = %+v, want Checked=2 Removed=2 Failed=0 More=true", r1)
	}
	if got := remaining(); got != 3 {
		t.Fatalf("remaining after pass 1 = %d, want 3", got)
	}

	// Pass 2: bound 2 -> removes 2 more, reports More=true, 1 remains.
	r2 := e.TidyDeletedReceipts(ctx, "", 2)
	if r2.Checked != 2 || r2.Removed != 2 || r2.Failed != 0 || !r2.More {
		t.Fatalf("pass 2 = %+v, want Checked=2 Removed=2 Failed=0 More=true", r2)
	}
	if got := remaining(); got != 1 {
		t.Fatalf("remaining after pass 2 = %d, want 1", got)
	}

	// Pass 3: removes the last 1, reports More=false, both batch dirs gone.
	r3 := e.TidyDeletedReceipts(ctx, "", 2)
	if r3.Checked != 1 || r3.Removed != 1 || r3.Failed != 0 || r3.More {
		t.Fatalf("pass 3 = %+v, want Checked=1 Removed=1 Failed=0 More=false", r3)
	}
	if got := remaining(); got != 0 {
		t.Fatalf("remaining after pass 3 = %d, want 0", got)
	}
	for _, batch := range []string{"cleanup-old-a", "cleanup-old-b"} {
		if _, err := os.Lstat(filepath.Join(e.QuarantineDir, batch)); !os.IsNotExist(err) {
			t.Fatalf("batch dir %s still exists: %v", batch, err)
		}
	}
}

// Folders that are kept must not use up the bound, or a pass that meets them
// first would never get past them.
func TestTidyKeptReceiptsDoNotUseUpTheBound(t *testing.T) {
	e, root, _ := fixtureEngine(t)
	for i := range 6 {
		item := seedOldDeleted(t, e, "cleanup-mixed", fmt.Sprintf("act-%d", i), filepath.Join(root, fmt.Sprintf("mixed-%d", i)))
		if i < 4 {
			if err := os.WriteFile(filepath.Join(filepath.Dir(item.Destination), "extra"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	for range 2 {
		e.TidyDeletedReceipts(context.Background(), "", 1)
	}
	left, err := os.ReadDir(filepath.Join(e.QuarantineDir, "cleanup-mixed"))
	if err != nil || len(left) != 4 {
		t.Fatalf("%d folders left, want the 4 with an extra file: %v", len(left), err)
	}
}

func TestTidyDeletedReceiptsForeignFileAndNonRegularKeepEverything(t *testing.T) {
	e, root, clock := fixtureEngine(t)
	ctx := context.Background()

	// Case 1: foreign file present during Delete itself.
	src := filepath.Join(root, "with-foreign")
	if err := os.WriteFile(src, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	item := prepareNamedFixture(t, e, "cleanup-foreign", "act-foreign", src, core.RetentionNone)
	var err error
	if item, err = e.Quarantine(ctx, item); err != nil {
		t.Fatal(err)
	}
	receiptDir := filepath.Dir(item.Destination)
	foreignPath := filepath.Join(receiptDir, "extra.txt")
	if err := os.WriteFile(foreignPath, []byte("keep-me"), 0o600); err != nil {
		t.Fatal(err)
	}
	*clock = clock.Add(time.Minute)

	// Delete must still succeed and record CleanupDeleted, leaving all files intact.
	item, err = e.Delete(ctx, item)
	if err != nil || item.State != core.CleanupDeleted {
		t.Fatalf("delete with foreign file failed: %+v %v", item.State, err)
	}
	for _, name := range []string{receiptManifestName, deletionMarkerName, "extra.txt"} {
		if _, err := os.Lstat(filepath.Join(receiptDir, name)); err != nil {
			t.Fatalf("%s was removed despite foreign entry: %v", name, err)
		}
	}

	// Case 2: manifest.json replaced by a symlink on an old deleted receipt.
	symItem := seedOldDeleted(t, e, "cleanup-symfile", "act-symfile", filepath.Join(root, "symfile"))
	symReceipt := filepath.Dir(symItem.Destination)
	outside := filepath.Join(root, "outside-manifest")
	if err := os.WriteFile(outside, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(symReceipt, receiptManifestName)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(symReceipt, receiptManifestName)); err != nil {
		t.Fatal(err)
	}

	report := e.TidyDeletedReceipts(ctx, "", 100)
	if report.Removed != 0 || report.Failed != 2 || len(report.Warnings) != 2 {
		t.Fatalf("tidy report = %+v, want Removed=0 Failed=2 Warnings=2", report)
	}
	for _, name := range []string{receiptManifestName, deletionMarkerName, "extra.txt"} {
		if _, err := os.Lstat(filepath.Join(receiptDir, name)); err != nil {
			t.Fatalf("%s missing after tidy pass: %v", name, err)
		}
	}
	for _, name := range []string{receiptManifestName, deletionMarkerName} {
		if _, err := os.Lstat(filepath.Join(symReceipt, name)); err != nil {
			t.Fatalf("%s missing in symlinked-manifest receipt: %v", name, err)
		}
	}
	if _, err := os.Lstat(outside); err != nil {
		t.Fatalf("outside symlink target was touched: %v", err)
	}
}

func TestTidyDeletedReceiptsDoesNotFollowSymlinkedDirectories(t *testing.T) {
	e, root, _ := fixtureEngine(t)
	ctx := context.Background()

	// Case 1: receipt directory (<cleanupID>/<actionID>) is a symlink to outside dir.
	item1 := seedOldDeleted(t, e, "cleanup-sym-receipt", "act-1", filepath.Join(root, "s1"))
	receipt1 := filepath.Dir(item1.Destination)
	outside1 := filepath.Join(root, "outside-receipt")
	if err := os.Rename(receipt1, outside1); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside1, receipt1); err != nil {
		t.Fatal(err)
	}

	// Case 2: batch directory (<cleanupID>) is a symlink to outside dir.
	item2 := seedOldDeleted(t, e, "cleanup-sym-batch", "act-2", filepath.Join(root, "s2"))
	batch2 := filepath.Dir(filepath.Dir(item2.Destination))
	outside2 := filepath.Join(root, "outside-batch")
	if err := os.Rename(batch2, outside2); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside2, batch2); err != nil {
		t.Fatal(err)
	}

	report := e.TidyDeletedReceipts(ctx, "", 100)
	if report.Removed != 0 || report.Failed != 2 || len(report.Warnings) != 2 {
		t.Fatalf("tidy report = %+v, want Removed=0 Failed=2 Warnings=2", report)
	}
	for _, p := range []string{
		filepath.Join(outside1, receiptManifestName),
		filepath.Join(outside1, deletionMarkerName),
		filepath.Join(outside2, "act-2", receiptManifestName),
		filepath.Join(outside2, "act-2", deletionMarkerName),
	} {
		if _, err := os.Lstat(p); err != nil {
			t.Fatalf("outside symlink target %s was touched: %v", p, err)
		}
	}
}

func TestTidyDeletedReceiptsLeavesNonDeletedStatesUntouched(t *testing.T) {
	e, root, clock := fixtureEngine(t)
	ctx := context.Background()

	makeSrc := func(name string) string {
		p := filepath.Join(root, name)
		if err := os.WriteFile(p, []byte("data-"+name), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// 1. prepared
	prep := prepareNamedFixture(t, e, "cleanup-prep", "act-prep", makeSrc("prep"), core.Retention30Days)

	// 2. quarantined
	quar := prepareNamedFixture(t, e, "cleanup-quar", "act-quar", makeSrc("quar"), core.Retention30Days)
	var err error
	if quar, err = e.Quarantine(ctx, quar); err != nil {
		t.Fatal(err)
	}

	// 3. restored
	rest := prepareNamedFixture(t, e, "cleanup-rest", "act-rest", makeSrc("rest"), core.Retention30Days)
	if rest, err = e.Quarantine(ctx, rest); err != nil {
		t.Fatal(err)
	}
	if rest, err = e.Restore(ctx, rest); err != nil || rest.State != core.CleanupRestored {
		t.Fatalf("restore: %+v %v", rest.State, err)
	}

	// 4. investigate
	inv := prepareNamedFixture(t, e, "cleanup-inv", "act-inv", makeSrc("inv"), core.Retention30Days)
	if inv, err = e.Quarantine(ctx, inv); err != nil {
		t.Fatal(err)
	}
	if inv, _ = e.investigate(ctx, inv, "fixture"); inv.State != core.CleanupInvestigate {
		t.Fatalf("investigate: %+v", inv.State)
	}

	// 5. superseded_by_original (via Delete when identical original reappears)
	supSrc := makeSrc("sup")
	sup := prepareNamedFixture(t, e, "cleanup-sup", "act-sup", supSrc, core.RetentionNone)
	if sup, err = e.Quarantine(ctx, sup); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(supSrc, []byte("data-sup"), 0o600); err != nil {
		t.Fatal(err)
	}
	*clock = clock.Add(time.Minute)
	if sup, err = e.Delete(ctx, sup); err != nil || sup.State != core.CleanupSuperseded {
		t.Fatalf("supersede: %+v %v", sup.State, err)
	}

	// Run tidy pass: none of these 5 states may be touched.
	report := e.TidyDeletedReceipts(ctx, "", 100)
	if report.Checked != 0 || report.Removed != 0 || report.RemovedBatches != 0 || report.Failed != 0 {
		t.Fatalf("tidy touched non-deleted receipts: %+v", report)
	}
	for label, item := range map[string]core.CleanupItem{
		"prepared":    prep,
		"quarantined": quar,
		"restored":    rest,
		"investigate": inv,
		"superseded":  sup,
	} {
		manifest := filepath.Join(filepath.Dir(item.Destination), receiptManifestName)
		if _, err := os.Lstat(manifest); err != nil {
			t.Fatalf("%s manifest was removed: %v", label, err)
		}
	}
}

func TestTidyCrashBeforeRowCommitStillSettlesAsDeleted(t *testing.T) {
	e, item, _ := expiredGoneFixture(t)
	ctx := context.Background()
	if err := writeDeletionMarker(item); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(item.Destination); err != nil {
		t.Fatal(err)
	}

	// Crash before row commit: row is still quarantined, so tidy must leave marker intact.
	report := e.TidyDeletedReceipts(ctx, "", 100)
	if report.Removed != 0 || report.Failed != 0 {
		t.Fatalf("tidy touched uncommitted quarantined receipt: %+v", report)
	}
	receiptDir := filepath.Dir(item.Destination)
	if _, err := os.Lstat(filepath.Join(receiptDir, deletionMarkerName)); err != nil {
		t.Fatalf("deletion marker was removed before row commit: %v", err)
	}

	// Next expiry settles via settleAbsent, commits CleanupDeleted, and the pass removes the receipt dir.
	item, err := e.Delete(ctx, item)
	if err != nil || item.State != core.CleanupDeleted {
		t.Fatalf("settleAbsent delete: %+v %v", item.State, err)
	}
	tidyAll(t, e)
	if _, err := os.Lstat(receiptDir); !os.IsNotExist(err) {
		t.Fatalf("receiptDir still exists after settleAbsent commit: %v", err)
	}
}

func TestTidyCrashHalfwayThroughIsFinishedNextPass(t *testing.T) {
	e, root, _ := fixtureEngine(t)
	ctx := context.Background()

	// 1. Crashed after removing manifest.json (only deleting remains).
	onlyMarker := seedOldDeleted(t, e, "cleanup-half-1", "act-1", filepath.Join(root, "h1"))
	if err := os.Remove(filepath.Join(filepath.Dir(onlyMarker.Destination), receiptManifestName)); err != nil {
		t.Fatal(err)
	}

	// 2. Crashed after removing deleting (only manifest.json remains).
	onlyManifest := seedOldDeleted(t, e, "cleanup-half-2", "act-2", filepath.Join(root, "h2"))
	if err := os.Remove(filepath.Join(filepath.Dir(onlyManifest.Destination), deletionMarkerName)); err != nil {
		t.Fatal(err)
	}

	// 3. Crashed after removing both files (empty receipt dir remains).
	emptyReceipt := seedOldDeleted(t, e, "cleanup-half-3", "act-3", filepath.Join(root, "h3"))
	for _, name := range []string{receiptManifestName, deletionMarkerName} {
		if err := os.Remove(filepath.Join(filepath.Dir(emptyReceipt.Destination), name)); err != nil {
			t.Fatal(err)
		}
	}

	// 4. Crashed after removing receipt dir (empty batch dir remains).
	emptyBatch := seedOldDeleted(t, e, "cleanup-half-4", "act-4", filepath.Join(root, "h4"))
	if err := os.RemoveAll(filepath.Dir(emptyBatch.Destination)); err != nil {
		t.Fatal(err)
	}

	report := e.TidyDeletedReceipts(ctx, "", 100)
	if report.Removed != 3 || report.RemovedBatches != 4 || report.Failed != 0 || report.More {
		t.Fatalf("tidy report = %+v, want Removed=3 RemovedBatches=4 Failed=0 More=false", report)
	}
	for _, batch := range []string{"cleanup-half-1", "cleanup-half-2", "cleanup-half-3", "cleanup-half-4"} {
		if _, err := os.Lstat(filepath.Join(e.QuarantineDir, batch)); !os.IsNotExist(err) {
			t.Fatalf("batch %s still exists after recovery pass: %v", batch, err)
		}
	}
}
