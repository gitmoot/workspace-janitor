//go:build !linux

package cli

import (
	"context"
	"errors"
	"os"
)

type topWatcher struct{}

func openTopWatcher([]string) (*topWatcher, error) {
	return nil, errors.New("top-level watcher requires Linux inotify")
}
func (*topWatcher) close() error                  { return nil }
func (*topWatcher) unwatched() []skippedRoot      { return nil }
func (*topWatcher) armed() map[string]os.FileInfo { return nil }
func (*topWatcher) takeRebound() []string         { return nil }
func (*topWatcher) drain() []watchEvent           { return nil }
func (*topWatcher) next(context.Context) (watchEvent, error) {
	return watchEvent{}, errors.New("top-level watcher requires Linux inotify")
}
