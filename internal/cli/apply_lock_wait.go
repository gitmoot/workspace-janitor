package cli

import (
	"context"
	"time"
)

// cycleApplyLockWait bounds each wait of the daily cycle for the apply lock.
const cycleApplyLockWait = 10 * time.Minute

type applyLockWaitKey struct{}

// withApplyLockWait makes lockApply under ctx wait up to wait for the lock.
func withApplyLockWait(ctx context.Context, wait time.Duration) context.Context {
	return context.WithValue(ctx, applyLockWaitKey{}, wait)
}

func applyLockWait(ctx context.Context) time.Duration {
	wait, _ := ctx.Value(applyLockWaitKey{}).(time.Duration)
	return wait
}
