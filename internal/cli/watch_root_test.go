package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// Only the state of a root itself is skipped by the watcher and by disk
// measurement; a host fault that no re-arm can fix still fails, so a watcher
// out of inotify watches or a volume returning EIO is never silently blind.
func TestRootStateErrorSeparatesRootStateFromHostFaults(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	_, missing := os.Lstat(filepath.Join(dir, "missing"))
	_, underFile := os.Lstat(filepath.Join(file, "child"))
	for name, tc := range map[string]struct {
		err  error
		skip bool
	}{
		"missing":          {missing, true},
		"under a file":     {underFile, true},
		"not a directory":  {fmt.Errorf("%s: %w", file, errNotDirectory), true},
		"unreadable":       {fmt.Errorf("inotify %s: %w", dir, syscall.EACCES), true},
		"symlink loop":     {fmt.Errorf("inotify %s: %w", dir, syscall.ELOOP), true},
		"watch limit":      {fmt.Errorf("inotify %s: %w", dir, syscall.ENOSPC), false},
		"out of memory":    {fmt.Errorf("inotify %s: %w", dir, syscall.ENOMEM), false},
		"io error":         {&os.PathError{Op: "stat", Path: dir, Err: syscall.EIO}, false},
		"invalid capacity": {fmt.Errorf("invalid filesystem capacity for %s", dir), false},
	} {
		if tc.err == nil {
			t.Fatalf("%s: fixture produced no error", name)
		}
		if got := rootStateError(tc.err); got != tc.skip {
			t.Errorf("%s (%v): rootStateError = %v, want %v", name, tc.err, got, tc.skip)
		}
	}
}
