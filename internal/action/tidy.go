package action

import (
	"context"
	"fmt"

	"github.com/gitmoot/workspace-janitor/internal/core"
)

// DefaultTidyLimit bounds how many deleted receipt directories one expiry
// pass inspects, so catching up on a large backlog does not stall a cycle.
const DefaultTidyLimit = 50000

// maxTidyWarnings caps the warnings kept in one TidyReport so a large
// backlog of unexpected entries cannot bloat a cycle's JSON output.
const maxTidyWarnings = 50

// TidyReport summarizes one bounded pass over deleted receipt directories.
// Tidying failures are warnings and counts; they never change an item's
// state and never fail expiry.
type TidyReport struct {
	Checked        int      `json:"checked"`
	Removed        int      `json:"removed"`
	RemovedBatches int      `json:"removed_batches,omitempty"`
	Failed         int      `json:"failed,omitempty"`
	More           bool     `json:"more,omitempty"`
	Warnings       []string `json:"warnings,omitempty"`
}

// Any reports whether the pass removed anything, hit a failure or stopped at
// its per-cycle bound with more work remaining.
func (r TidyReport) Any() bool {
	return r.Removed > 0 || r.RemovedBatches > 0 || r.Failed > 0 || r.More
}

func (r *TidyReport) addWarning(msg string) {
	if len(r.Warnings) < maxTidyWarnings {
		r.Warnings = append(r.Warnings, msg)
	}
}

// TidyDeletedReceipts removes leftover receipt directories (manifest.json
// and deleting only) for rows already committed as CleanupDeleted, and then
// removes empty cleanup-<id> directories. When cleanupID is empty it scans
// QuarantineDir one cleanup batch at a time without loading all rows at
// once, stopping after limit deleted receipt directories.
func (e *Engine) TidyDeletedReceipts(ctx context.Context, cleanupID string, limit int) TidyReport {
	if limit <= 0 {
		limit = DefaultTidyLimit
	}
	return tidyDeletedReceipts(ctx, e, cleanupID, limit)
}

// tidyDeletedReceipt removes the receipt directory of one item whose row has
// already been committed as CleanupDeleted, then its cleanup-<id> directory
// if empty. It never touches any other state.
func (e *Engine) tidyDeletedReceipt(item core.CleanupItem) error {
	if item.State != core.CleanupDeleted {
		return fmt.Errorf("refusing to tidy receipt in state %s", item.State)
	}
	return tidyDeletedReceiptDir(e.QuarantineDir, item)
}
