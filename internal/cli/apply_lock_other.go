//go:build !linux

package cli

import (
	"context"
	"errors"
)

func lockApply(context.Context, string) (func(), error) {
	return nil, errors.New("confirmed apply requires Linux process locking")
}

// Restore runs unlocked here, so nothing can be serialized with it.
func tryLockApply(stateDir string) (func(), bool, error) {
	_, err := lockApply(context.Background(), stateDir)
	return nil, false, err
}

// Confirmed restore worked before Linux-only process locking was introduced.
// Preserve that path; confirmed apply still fails closed on this platform.
func lockRestore(context.Context, string) (func(), error) { return func() {}, nil }

// Watching is Linux-only; elsewhere there is no concurrent scanner to wait for.
func lockScan(context.Context, string) (func(), error) { return func() {}, nil }

func tryLockScan(string) (func(), bool, error) { return func() {}, true, nil }

func tryLockTrim(string) (func(), bool, error) { return func() {}, true, nil }
