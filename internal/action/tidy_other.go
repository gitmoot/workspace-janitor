//go:build !linux

package action

import "context"

func tidyDeletedReceipts(_ context.Context, _ *Engine, _ string, _ int) TidyReport {
	return TidyReport{}
}
