//go:build !linux

package action

import (
	"context"
	"errors"

	"github.com/gitmoot/workspace-janitor/internal/core"
)

func tidyDeletedReceiptDir(_ string, _ core.CleanupItem) error {
	return errors.New("anchored receipt tidying is not supported on this platform")
}

func tidyDeletedReceipts(_ context.Context, _ *Engine, _ string, _ int) TidyReport {
	return TidyReport{}
}
