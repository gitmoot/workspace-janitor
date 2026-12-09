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
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type topWatcher struct {
	fd int
	// roots maps each watch descriptor to the one configured root armed on
	// it and the directory it was armed on.
	roots map[int32]armedRoot
	// retired maps a descriptor unbindStale removed to its root until the
	// kernel's IN_IGNORED for it arrives: events queued on it before the
	// removal still name that root (#319).
	retired map[int32]string
	pending []watchEvent
	buffer  []byte
	// skipped lists the configured roots this watcher could not arm, each
	// with why. next retries them every watchRearmInterval.
	skipped []skippedRoot
	retryAt time.Time
}

// armedRoot is a configured root and the directory its watch observes.
type armedRoot struct {
	path string
	info os.FileInfo
}

// watchRearmInterval is how often the watcher retries a root it could not
// arm and checks that every armed root still names the directory it
// watches. A root's parent is not watched, so nothing else tells it a
// missing root came back or a symlinked parent was retargeted.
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
	w := &topWatcher{fd: fd, roots: make(map[int32]armedRoot, len(paths)), retired: make(map[int32]string),
		buffer: make([]byte, 32*1024), retryAt: time.Now().Add(watchRearmInterval)}
	for _, path := range paths {
		skip, _, err := w.tryArm(path)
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

// arm adds a watch on one root directory, never following a symlink, and
// returns its descriptor and the directory it observes.
func (w *topWatcher) arm(path string) (int32, os.FileInfo, error) {
	info, err := os.Lstat(path)
	switch {
	case err != nil:
		return 0, nil, err
	case info.Mode()&os.ModeSymlink != 0:
		return 0, nil, fmt.Errorf("symlink: %w", errNotDirectory)
	case !info.IsDir():
		return 0, nil, errNotDirectory
	}
	mask := uint32(unix.IN_CREATE | unix.IN_DELETE | unix.IN_MOVED_FROM | unix.IN_MOVED_TO |
		unix.IN_ATTRIB | unix.IN_CLOSE_WRITE | unix.IN_DELETE_SELF | unix.IN_MOVE_SELF |
		unix.IN_ONLYDIR | unix.IN_DONT_FOLLOW)
	wd, err := unix.InotifyAddWatch(w.fd, path, mask)
	if err != nil {
		// Replaced or removed since the Lstat, or a host limit.
		return 0, nil, fmt.Errorf("inotify: %w", err)
	}
	return int32(wd), info, nil
}

// tryArm arms one root and reports whether path now holds a descriptor. A
// root in a root state comes back as the skippedRoot to keep, its reason
// without the path; a host fault is an error. Two roots naming one
// directory (a symlinked parent) get one descriptor from the kernel, and its
// events can only be attributed to one path: the directory's own path keeps
// it in any order, so an alias never takes a physical root's deletion
// guidance and a retargeted alias never carries it away. The other root
// comes back skipped (possibly the one that owned the descriptor until now):
// unwatched, its new paths still come from each scan's delta, and the retry
// arms it once it names a directory of its own.
func (w *topWatcher) tryArm(path string) (*skippedRoot, bool, error) {
	wd, info, err := w.arm(path)
	switch {
	case err == nil:
	case rootStateError(err):
		return &skippedRoot{Path: path, Reason: rootCause(err), cause: skipCause(err)}, false, nil
	default:
		return nil, false, fmt.Errorf("watch root %s: %w", path, err)
	}
	owner, shared := w.roots[wd]
	if !shared {
		w.roots[wd] = armedRoot{path: path, info: info}
		return nil, true, nil
	}
	if !physicalPath(path) || physicalPath(owner.path) {
		return aliasOf(path, owner.path), false, nil
	}
	w.roots[wd] = armedRoot{path: path, info: info}
	return aliasOf(owner.path, path), true, nil
}

// aliasOf is the skippedRoot for path, whose directory owner watches.
func aliasOf(path, owner string) *skippedRoot {
	return &skippedRoot{Path: path, Reason: "same directory as " + owner, cause: "alias of " + owner}
}

// skipCause is the stable state behind a root-state error: rearm compares
// it, never the diagnostic text, to decide whether a root changed.
func skipCause(err error) string {
	for _, cause := range []struct {
		err  error
		name string
	}{{fs.ErrNotExist, "missing"}, {errNotDirectory, "not a directory"}, {syscall.ENOTDIR, "not a directory"},
		{syscall.EACCES, "denied"}, {syscall.ELOOP, "loop"}} {
		if errors.Is(err, cause.err) {
			return cause.name
		}
	}
	return "unavailable"
}

// physicalPath reports whether path names its directory without a symlink.
func physicalPath(path string) bool {
	resolved, err := filepath.EvalSymlinks(path)
	return err == nil && resolved == path
}

// unbindStale drops every armed root whose path no longer names the
// directory its watch observes, such as one below a retargeted symlink or a
// root replaced in place: the descriptor would keep reporting the old
// directory under that path. Its kernel watch goes too, so the old
// directory stops filling the queue, but the descriptor stays retired to
// its root until the kernel confirms the removal, so the deletions queued
// on it are still reported (#319). The root joins the skipped list with no
// cause; the rearm that always follows arms it afresh or supplies one. It
// reports whether any root was dropped.
func (w *topWatcher) unbindStale() bool {
	dropped := false
	for wd, root := range w.roots {
		if info, err := os.Lstat(root.path); err == nil && os.SameFile(info, root.info) {
			continue
		}
		w.release(wd)
		// EINVAL: the kernel already removed it, its IN_IGNORED queued.
		_, _ = unix.InotifyRmWatch(w.fd, uint32(wd))
		dropped = true
	}
	return dropped
}

// release moves wd's root to the skipped list and keeps wd retired to it
// until the kernel's IN_IGNORED for wd.
func (w *topWatcher) release(wd int32) {
	root := w.roots[wd]
	delete(w.roots, wd)
	w.retired[wd] = root.path
	w.skipped = append(w.skipped, skippedRoot{Path: root.path})
}

// rearm retries every skipped root. It reports whether any root changed
// state: armed, took its directory's descriptor from an alias, or stayed
// unwatched for a new cause, such as an alias whose missing parent came
// back and now names a watched directory: scannable again, it needs the
// rescan as much as a root that armed (#318). A root still in a root state
// keeps its fresh reason, and a host fault fails as it does when the
// watcher opens.
func (w *topWatcher) rearm() (bool, error) {
	changed := false
	// A fresh slice: reports already written hold the previous one.
	var still []skippedRoot
	for _, root := range w.skipped {
		skip, armed, err := w.tryArm(root.Path)
		if err != nil {
			return false, err
		}
		if armed {
			changed = true
		}
		if skip != nil {
			// A takeover leaves the displaced alias, armed reports it.
			changed = changed || skip.cause != root.cause
			still = append(still, *skip)
		}
	}
	w.skipped = still
	return changed, nil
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
		if !time.Now().Before(w.retryAt) {
			w.retryAt = time.Now().Add(watchRearmInterval)
			dropped := w.unbindStale()
			changed := false
			if len(w.skipped) != 0 {
				var err error
				if changed, err = w.rearm(); err != nil {
					return watchEvent{}, err
				}
			}
			if dropped || changed {
				// A root came back or was rebound, its watch already in
				// place. A rescan requests the full scan that sees what
				// changed there meanwhile, without reopening every other
				// watch or discarding what is queued.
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
		if err := w.parse(w.buffer[:n]); err != nil {
			// A truncated or malformed kernel batch cannot establish absence.
			w.pending = append(w.pending, watchEvent{Overflow: true})
		}
	}
}

// parse queues one kernel batch in order. Only a kernel queue overflow is a
// global gap. A root's own end is that root's alone: IN_IGNORED (its
// directory deleted or unmounted) releases the root, and IN_DELETE_SELF or
// IN_MOVE_SELF brings the retry forward, which rebinds the root and asks for
// a rescan, so nothing queued behind it is discarded by a reopen.
func (w *topWatcher) parse(data []byte) error {
	const header = 16 // struct inotify_event, before its variable-length name
	for len(data) > 0 {
		if len(data) < header {
			return errors.New("truncated inotify header")
		}
		wd := int32(binary.NativeEndian.Uint32(data[:4]))
		mask := binary.NativeEndian.Uint32(data[4:8])
		nameLen := binary.NativeEndian.Uint32(data[12:16])
		if nameLen > uint32(len(data)-header) {
			return errors.New("truncated inotify name")
		}
		name := strings.TrimRight(string(data[header:header+int(nameLen)]), "\x00")
		data = data[header+int(nameLen):]
		root, bound := w.roots[wd]
		retired, wasBound := w.retired[wd]
		switch {
		case mask&unix.IN_Q_OVERFLOW != 0:
			w.pending = append(w.pending, watchEvent{Overflow: true})
		case mask&unix.IN_IGNORED != 0:
			if bound {
				w.release(wd)
				w.retryAt = time.Time{}
			}
			delete(w.retired, wd)
		case mask&(unix.IN_DELETE_SELF|unix.IN_MOVE_SELF) != 0:
			if bound {
				w.retryAt = time.Time{}
			}
		case name == "":
		case bound:
			w.pending = append(w.pending, watchEvent{Root: root.path, Name: name})
		case wasBound:
			w.pending = append(w.pending, watchEvent{Root: retired, Name: name})
		}
	}
	return nil
}
