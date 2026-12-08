//go:build !linux

package cli

import (
	"context"
	"errors"
)

type watchEvent struct {
	Root     string
	Name     string
	Overflow bool
}

type topWatcher struct{ skipped []skippedRoot }

type skippedRoot struct {
	Path   string
	Reason string
}

func openTopWatcher([]string) (*topWatcher, error) {
	return nil, errors.New("top-level watcher requires Linux inotify")
}
func (*topWatcher) close() error { return nil }
func (*topWatcher) next(context.Context) (watchEvent, error) {
	return watchEvent{}, errors.New("top-level watcher requires Linux inotify")
}
