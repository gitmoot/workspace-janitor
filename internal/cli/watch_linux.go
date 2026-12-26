//go:build linux

package cli

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

type topWatcher struct {
	fd int
	// roots maps each watch descriptor to the one configured root armed on
	// it and the directory it was armed on.
	roots map[int32]armedRoot
	// rebound lists the roots whose watch ended or went stale since the
	// last rescan. No name queued around such a change can be attributed
	// to one directory, so the rescan reconciles each of these roots whole.
	rebound []string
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

// current reports whether the root's path still names the directory its
// watch observes.
func (r armedRoot) current() bool { return sameDirectory(r.path, r.info) }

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
	w := &topWatcher{fd: fd, roots: make(map[int32]armedRoot, len(paths)),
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
	if err != nil {
		if cause := rootState(err); cause != "" {
			return &skippedRoot{Path: path, Reason: rootCause(err), cause: cause}, false, nil
		}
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

// physicalPath reports whether path names its directory without a symlink.
func physicalPath(path string) bool {
	resolved, err := filepath.EvalSymlinks(path)
	return err == nil && resolved == path
}

// unbindStale drops every armed root whose path no longer names the
// directory its watch observes, such as one below a retargeted symlink, a
// renamed ancestor or a root replaced in place: the descriptor would keep
// reporting another directory under that path.
func (w *topWatcher) unbindStale() {
	for wd, root := range w.roots {
		if !root.current() {
			w.unbind(wd)
		}
	}
}

// unbind ends wd and removes its kernel watch, which still exists.
func (w *topWatcher) unbind(wd int32) {
	w.end(wd)
	// EINVAL: the kernel removed it meanwhile, its IN_IGNORED queued.
	_, _ = unix.InotifyRmWatch(w.fd, uint32(wd))
	w.retryAt = time.Time{}
}

// end unbinds wd. Whatever its descriptor still has queued is dropped: a
// name queued around the change may come from the directory the root named
// or from the one it names now, and no event says which. Neither keeping
// such names as hints nor narrowing what they may claim survived review
// (#320 rounds 2-6, #328): the root is instead reconciled whole. It joins
// the skipped list with no cause, for the rearm that follows to arm afresh
// or explain, and joins rebound, so the rescan reports everything it now
// holds and everything its baseline lost (reconcileWatch).
func (w *topWatcher) end(wd int32) {
	root := w.roots[wd]
	delete(w.roots, wd)
	w.skipped = append(w.skipped, skippedRoot{Path: root.path})
	w.rebound = append(w.rebound, root.path)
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

func (w *topWatcher) armed() map[string]os.FileInfo {
	armed := make(map[string]os.FileInfo, len(w.roots))
	for _, root := range w.roots {
		armed[root.path] = root.info
	}
	return armed
}

func (w *topWatcher) takeRebound() []string {
	rebound := w.rebound
	w.rebound = nil
	return rebound
}

// watchDrainReads caps the non-blocking reads made to drain an overflowing
// descriptor before closing it, so continuous churn cannot stall recovery.
const watchDrainReads = 64

func (w *topWatcher) drain() []watchEvent {
	for range watchDrainReads {
		n, err := unix.Read(w.fd, w.buffer)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil || n == 0 {
			break
		}
		_ = w.parse(w.buffer[:n])
	}
	events := w.pending
	w.pending = nil
	return events
}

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
			w.unbindStale()
			changed := false
			if len(w.skipped) != 0 {
				var err error
				if changed, err = w.rearm(); err != nil {
					return watchEvent{}, err
				}
			}
			// After the work: an unbind above asks for a retry this tick
			// has just made.
			w.retryAt = time.Now().Add(watchRearmInterval)
			if changed || len(w.rebound) != 0 {
				// A root came back or was rebound, its watch already in
				// place. A rescan requests the full scan that sees what
				// changed there meanwhile, without reopening every other
				// watch or discarding what is queued.
				event := watchEvent{Rescan: true, Rebound: w.rebound}
				w.rebound = nil
				return event, nil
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
// global gap. A root's own end (IN_DELETE_SELF, IN_MOVE_SELF, IN_IGNORED)
// is that root's alone: the root is unbound and retried at once, and the
// retry's rescan re-verifies it, even when the same directory came straight
// back, without reopening any other watch or discarding what is queued.
func (w *topWatcher) parse(data []byte) error {
	const header = 16 // struct inotify_event, before its variable-length name
	// The roots this batch confirmed still name their directory. A renamed
	// ancestor or retargeted parent link gives the root no event of its
	// own; the first name after one unbinds the root, whose rescan then
	// reconciles it whole.
	var current map[int32]bool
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
		// The kernel pads the name with NULs; it is decoded only if queued.
		name := bytes.TrimRight(data[header:header+int(nameLen)], "\x00")
		data = data[header+int(nameLen):]
		root, bound := w.roots[wd]
		switch {
		case mask&unix.IN_Q_OVERFLOW != 0:
			w.pending = append(w.pending, watchEvent{Overflow: true})
		case !bound:
			// An unbound descriptor: its root is reconciled whole.
		case mask&unix.IN_IGNORED != 0:
			// The kernel already removed the watch.
			w.end(wd)
			w.retryAt = time.Time{}
		case mask&(unix.IN_DELETE_SELF|unix.IN_MOVE_SELF) != 0:
			w.unbind(wd)
		case len(name) == 0:
		case !current[wd] && !root.current():
			w.unbind(wd)
		default:
			if current == nil {
				current = make(map[int32]bool)
			}
			current[wd] = true
			w.pending = append(w.pending, watchEvent{Root: root.path, Name: string(name)})
		}
	}
	return nil
}
