//go:build linux

package cli

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

type topWatcher struct {
	fd int
	// roots maps a watch descriptor to the first configured path armed on
	// it. Two roots can alias one directory (a symlinked parent) and the
	// kernel gives both the same descriptor; a later alias never takes over
	// an armed root's events, and a retargeted alias never inherits them.
	roots   map[int32]string
	pending []watchEvent
	buffer  []byte
	// skipped lists the configured roots this watcher could not arm, each
	// with why. next retries them every watchRearmInterval.
	skipped []skippedRoot
	retryAt time.Time
}

// watchRearmInterval is how often the watcher retries a root it could not
// arm. A root's parent is not watched, so nothing else tells it a missing
// root came back.
const watchRearmInterval = 5 * time.Second

// openTopWatcher watches every root it can. A root that is missing,
// unreadable, a symlink or no longer a directory is skipped, not fatal: an
// owner may delete or replace a root at any time, and a watcher that exits on
// it also stops capacity sampling (live 2026-12-08: a deleted root
// crash-looped janitor-watch and stalled every review request). A host fault,
// such as an exhausted inotify watch limit, still fails: no retry fixes it.
func openTopWatcher(paths []string) (*topWatcher, error) {
	for _, path := range paths {
		if !filepath.IsAbs(path) {
			return nil, fmt.Errorf("watch root %s is not an absolute path", path)
		}
	}
	fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	if err != nil {
		return nil, err
	}
	w := &topWatcher{fd: fd, roots: make(map[int32]string, len(paths)), buffer: make([]byte, 32*1024),
		retryAt: time.Now().Add(watchRearmInterval)}
	for _, path := range paths {
		skip, err := w.tryArm(path)
		if err != nil {
			_ = unix.Close(fd)
			return nil, err
		}
		if skip != nil {
			w.skipped = append(w.skipped, *skip)
		}
	}
	return w, nil
}

// arm adds a watch on one root directory, never following a symlink.
func (w *topWatcher) arm(path string) error {
	info, err := os.Lstat(path)
	switch {
	case err != nil:
		return err
	case info.Mode()&os.ModeSymlink != 0:
		return fmt.Errorf("symlink: %w", errNotDirectory)
	case !info.IsDir():
		return errNotDirectory
	}
	mask := uint32(unix.IN_CREATE | unix.IN_DELETE | unix.IN_MOVED_FROM | unix.IN_MOVED_TO |
		unix.IN_ATTRIB | unix.IN_CLOSE_WRITE | unix.IN_DELETE_SELF | unix.IN_MOVE_SELF |
		unix.IN_ONLYDIR | unix.IN_DONT_FOLLOW)
	wd, err := unix.InotifyAddWatch(w.fd, path, mask)
	if err != nil {
		// Replaced or removed since the Lstat, or a host limit.
		return fmt.Errorf("inotify: %w", err)
	}
	if _, armed := w.roots[int32(wd)]; !armed {
		w.roots[int32(wd)] = path
	}
	return nil
}

// tryArm arms one root. A root in a root state comes back as the skippedRoot
// to keep, its reason without the path; a host fault is an error.
func (w *topWatcher) tryArm(path string) (*skippedRoot, error) {
	err := w.arm(path)
	switch {
	case err == nil:
		return nil, nil
	case rootStateError(err):
		return &skippedRoot{Path: path, Reason: rootCause(err)}, nil
	}
	return nil, fmt.Errorf("watch root %s: %w", path, err)
}

// rearm retries every skipped root. It reports whether any root came back;
// a root still in a root state keeps its fresh reason, and a host fault
// fails as it does when the watcher opens.
func (w *topWatcher) rearm() (bool, error) {
	armed := false
	// A fresh slice: reports already written hold the previous one.
	var still []skippedRoot
	for _, root := range w.skipped {
		skip, err := w.tryArm(root.Path)
		switch {
		case err != nil:
			return false, err
		case skip != nil:
			still = append(still, *skip)
		default:
			armed = true
		}
	}
	w.skipped = still
	return armed, nil
}

// rootCause is err without the root path, which skippedRoot carries apart.
func rootCause(err error) string {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		return pathErr.Op + ": " + pathErr.Err.Error()
	}
	return err.Error()
}

func (w *topWatcher) unwatched() []skippedRoot { return w.skipped }

func (w *topWatcher) close() error { return unix.Close(w.fd) }

// next reports top-level changes only. The fixed poll interval bounds context
// cancellation without a goroutine blocked forever in read(2).
func (w *topWatcher) next(ctx context.Context) (watchEvent, error) {
	for {
		if len(w.pending) != 0 {
			event := w.pending[0]
			w.pending = w.pending[1:]
			return event, nil
		}
		if err := ctx.Err(); err != nil {
			return watchEvent{}, err
		}
		if len(w.skipped) != 0 && !time.Now().Before(w.retryAt) {
			w.retryAt = time.Now().Add(watchRearmInterval)
			armed, err := w.rearm()
			if err != nil {
				return watchEvent{}, err
			}
			if armed {
				// A root came back, already armed. A rescan requests the
				// full scan that sees what appeared there while it was
				// unwatched, without reopening every other watch.
				return watchEvent{Rescan: true}, nil
			}
		}
		fds := []unix.PollFd{{Fd: int32(w.fd), Events: unix.POLLIN}}
		_, err := unix.Poll(fds, int((200 * time.Millisecond).Milliseconds()))
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return watchEvent{}, err
		}
		if fds[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			return watchEvent{Overflow: true}, nil
		}
		n, err := unix.Read(w.fd, w.buffer)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return watchEvent{}, err
		}
		w.pending, err = parseWatchEvents(w.buffer[:n], w.roots)
		if err != nil {
			// A truncated or malformed kernel batch cannot establish absence.
			return watchEvent{Overflow: true}, nil
		}
	}
}

func parseWatchEvents(data []byte, roots map[int32]string) ([]watchEvent, error) {
	const header = 16 // struct inotify_event, before its variable-length name
	var events []watchEvent
	for len(data) > 0 {
		if len(data) < header {
			return nil, errors.New("truncated inotify header")
		}
		wd := int32(binary.NativeEndian.Uint32(data[:4]))
		mask := binary.NativeEndian.Uint32(data[4:8])
		nameLen := binary.NativeEndian.Uint32(data[12:16])
		if nameLen > uint32(len(data)-header) {
			return nil, errors.New("truncated inotify name")
		}
		name := strings.TrimRight(string(data[header:header+int(nameLen)]), "\x00")
		data = data[header+int(nameLen):]
		if mask&(unix.IN_Q_OVERFLOW|unix.IN_IGNORED|unix.IN_DELETE_SELF|unix.IN_MOVE_SELF) != 0 {
			events = append(events, watchEvent{Overflow: true})
			continue
		}
		if root, ok := roots[wd]; ok && name != "" {
			events = append(events, watchEvent{Root: root, Name: name})
		}
	}
	return events, nil
}
