package collect

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gitmoot/workspace-janitor/internal/core"
	"github.com/gitmoot/workspace-janitor/internal/noentry"
)

// collectDeepSize computes recursive sizes for directory entries.
//
// It is opt-in because it is the expensive pass: a default scan stays at
// lstat metadata. Even when enabled it reads no file contents, follows no
// symlink, stays on the entry's filesystem unless the root permits crossing,
// and stops at the configured entry and depth bounds. A size that hit a
// bound or could not read a subtree is reported as partial, never as a
// measured total.
func collectDeepSize(ctx context.Context, opts *Options, entries []core.Entry, now time.Time) core.CollectorReport {
	report := core.CollectorReport{Name: CollectorDeepSize, Status: core.CollectorRan}
	// Each root gets its own budget, so one enormous tree cannot leave every
	// later root unsized. With DeepSizePerEntry each directory entry gets its
	// own budget instead, so one enormous entry cannot leave its siblings
	// unsized either. So does a cache with a max_bytes limit, always: a limit
	// on a cache that is never measured never acts.
	limited := map[string]bool{}
	if opts.WorktreePolicy != nil {
		for _, cache := range opts.WorktreePolicy.Caches {
			if cache.MaxBytes > 0 {
				limited[cache.Path] = true
			}
		}
	}
	budgets := make(map[string]int, len(opts.Roots))
	rootsByPath := make(map[string]RootSpec, len(opts.Roots))
	for _, root := range opts.Roots {
		rootsByPath[root.Path] = root
	}
	// The metadata walk reports a mount-boundary directory without entering it.
	// Measure every entry against its root's device, not its own, so the
	// separate deep pass cannot start a walk inside that other filesystem.
	rootDevices := make(map[string]rootDevice, len(opts.Roots))

	lowerBounds := 0
	for i := range entries {
		entry := &entries[i]
		if entry.Kind != core.EntryKindDirectory {
			continue
		}
		if opts.noEntry.Holds(entry.Path, entry.FilesystemID) {
			entry.SizeIsLowerBound = true
			addEvidence(entry, core.Evidence{Source: core.SourceFilesystem, Signal: "deep_size_skipped", Detail: noentry.Reason, ObservedAt: now})
			continue
		}
		if opts.DeepSizePerEntry && strings.HasPrefix(filepath.Base(entry.Path), ".") {
			addEvidence(entry, core.Evidence{
				Source:     core.SourceFilesystem,
				Signal:     "deep_size_skipped",
				Detail:     "dot-named entries are never archive category items, so they are not deep-sized",
				ObservedAt: now,
			})
			continue
		}
		if err := ctx.Err(); err != nil {
			report.Status = core.CollectorPartial
			report.Detail = err.Error()
			return report
		}
		root := rootsByPath[entry.Root]
		budget, seen := budgets[entry.Root]
		own := opts.DeepSizePerEntry || limited[entry.Path]
		if !seen || own {
			budget = opts.Limits.DeepSizeMaxEntries
		}
		var rd rootDevice
		if !root.CrossFilesystem {
			cached := false
			rd, cached = rootDevices[entry.Root]
			if !cached {
				rd = statRootDevice(entry.Root)
				rootDevices[entry.Root] = rd
			}
		}
		sum := &sizeSum{
			crossFilesystem: root.CrossFilesystem,
			device:          entry.FilesystemID.Device,
			maxDepth:        opts.Limits.DeepSizeMaxDepth,
			budget:          budget,
			newest:          entry.ModifiedAt,
			noEntry:         opts.noEntry,
		}
		if entry.Kind == core.EntryKindDirectory && isGitDir(entry.Path) {
			// A Git directory's own mtime moves with every lock file.
			sum.newest = time.Time{}
		}
		switch {
		case root.CrossFilesystem || (rd.err == nil && !rd.known):
			// Crossing is allowed, or this platform exposes no device identity.
			sum.walk(ctx, entry.Path, 1)
		case rd.err != nil:
			sum.blind = true
			sum.note(fmt.Sprintf("root %s device is unknown (%v), so %s was not sized", entry.Root, rd.err, entry.Path))
		case entry.FilesystemID.Device != rd.device:
			// Unknown, never zero: the bytes behind a boundary are simply unseen.
			sum.blind = true
			sum.note(fmt.Sprintf("stopped at mount boundary %s (device %d, root device %d)", entry.Path, entry.FilesystemID.Device, rd.device))
		default:
			sum.walk(ctx, entry.Path, 1)
		}
		if !own {
			budgets[entry.Root] = sum.budget
		}
		report.Visited += sum.visited
		report.Recorded++

		entry.SizeBytes = sum.bytes
		if !sum.partial() {
			entry.LatestModifiedAt = sum.newest
		}
		entry.SizeIsDeep = true
		entry.SizeIsLowerBound = sum.partial()
		detail := fmt.Sprintf("%d byte(s) across %d entrie(s)", sum.bytes, sum.visited)
		switch {
		case sum.unknown():
			report.Unknowns++
			report.Status = core.CollectorPartial
			addEvidence(entry, core.Evidence{
				Source:     core.SourceFilesystem,
				Signal:     "unknown:deep_size_partial",
				Detail:     fmt.Sprintf("%s; incomplete: %s", detail, sum.reason),
				ObservedAt: now,
			})
		case sum.limited:
			// Hitting the entry or depth budget only stops counting: the
			// size is a lower bound, not a blind spot. Nothing unseen here
			// bears on safety, which re-observes the target and walks the
			// whole deletion tree for mount points before mutating.
			lowerBounds++
			addEvidence(entry, core.Evidence{
				Source:     core.SourceFilesystem,
				Signal:     "deep_size_lower_bound",
				Detail:     fmt.Sprintf("at least %s; stopped: %s", detail, sum.reason),
				ObservedAt: now,
			})
		default:
			addEvidence(entry, core.Evidence{
				Source:     core.SourceFilesystem,
				Signal:     "deep_size",
				Detail:     detail,
				ObservedAt: now,
			})
		}
	}

	if report.Detail == "" {
		each := ""
		if opts.DeepSizePerEntry {
			each = " each"
		}
		report.Detail = fmt.Sprintf("sized %d director(ies) within %d entrie(s)%s",
			report.Recorded, opts.Limits.DeepSizeMaxEntries, each)
		if report.Unknowns > 0 {
			// A blind or failed walk is still recorded, so say how many of
			// those directories were not fully observed.
			report.Detail += fmt.Sprintf("; %d size(s) are incomplete", report.Unknowns)
		}
		if lowerBounds > 0 {
			report.Detail += fmt.Sprintf("; %d size(s) are lower bounds", lowerBounds)
		}
	}
	return report
}

// sizeSum accumulates a bounded recursive size.
type sizeSum struct {
	crossFilesystem bool
	device          uint64
	maxDepth        int
	budget          int
	noEntry         noentry.Guard

	bytes   int64
	visited int
	newest  time.Time
	// limited means the entry or depth budget, or a directory the policy
	// never lets a scan enter, stopped the count.
	limited bool
	// blind means part of the tree could not be observed at all: a
	// cancelled walk or a mount boundary the root does not cross.
	blind    bool
	failures int
	reason   string
}

func (s *sizeSum) partial() bool { return s.limited || s.unknown() }

// unknown reports a gap in what was observed, as opposed to a count that
// was merely cut short.
func (s *sizeSum) unknown() bool { return s.blind || s.failures > 0 }

func (s *sizeSum) note(reason string) {
	if s.reason == "" {
		s.reason = reason
	}
}

// gitBookkeeping names what read-only Git commands rewrite inside a Git
// directory: `git status` refreshes the index, `git fetch` writes FETCH_HEAD,
// remote-tracking refs, new objects, reflogs and (for shallow clones) shallow.
// None of it is the owner's unsaved work, so it is counted in size but never
// makes a tree look recently changed. Local commits still move HEAD or
// refs/heads. Tags still count: a fetched tag cannot be told from a local one.
// The same rules apply inside each linked-worktree and submodule Git
// directory (.git/worktrees/NAME, .git/modules/PATH) and to an entry that is
// itself a Git directory, such as a bare repository.
var gitBookkeeping = map[string]bool{
	"index": true, "index.lock": true, "FETCH_HEAD": true, "ORIG_HEAD": true,
	"logs": true, "objects": true, "packed-refs": true, "shallow": true,
	filepath.Join("refs", "remotes"): true,
}

// isGitDir reports whether dir is a Git directory: a HEAD file plus either an
// object store (a repository) or a commondir file (a linked worktree).
func isGitDir(dir string) bool {
	head, err := os.Lstat(filepath.Join(dir, "HEAD"))
	if err != nil || !head.Mode().IsRegular() {
		return false
	}
	if objects, err := os.Lstat(filepath.Join(dir, "objects")); err == nil && objects.IsDir() {
		return true
	}
	common, err := os.Lstat(filepath.Join(dir, "commondir"))
	return err == nil && common.Mode().IsRegular()
}

// bookkeeping reports whether rel, a path relative to a .git directory, is
// Git bookkeeping or lies beneath it. The .git directory itself ("." here)
// is bookkeeping too: its mtime moves whenever a lock file is created.
func bookkeeping(rel string) bool {
	for p := rel; p != "." && p != string(filepath.Separator) && p != ""; p = filepath.Dir(p) {
		if gitBookkeeping[p] {
			return true
		}
	}
	return rel == "." || rel == filepath.Join("refs")
}

func (s *sizeSum) walk(ctx context.Context, dir string, depth int) {
	gitDir := ""
	if isGitDir(dir) {
		gitDir = dir
	}
	s.walkIn(ctx, dir, depth, gitDir)
}

// walkIn walks dir; gitDir is the enclosing .git directory, if any.
func (s *sizeSum) walkIn(ctx context.Context, dir string, depth int, gitDir string) {
	if ctx.Err() != nil {
		s.blind = true
		s.note("collection was cancelled")
		return
	}
	if depth > s.maxDepth {
		s.limited = true
		s.note(fmt.Sprintf("depth limit %d reached at %s", s.maxDepth, dir))
		return
	}
	names, err := readDirNamesBounded(dir, s.budget+1)
	if err != nil {
		s.failures++
		s.note(fmt.Sprintf("could not list %s: %v", dir, err))
		return
	}
	if names.bounded {
		s.limited = true
		s.note(fmt.Sprintf("entry budget reached in %s", dir))
	}

	for _, name := range names.names {
		if s.budget <= 0 {
			s.limited = true
			s.note("entry budget exhausted")
			return
		}
		path := filepath.Join(dir, name)
		info, err := os.Lstat(path)
		if err != nil {
			s.failures++
			s.note(fmt.Sprintf("lstat %s: %v", path, err))
			continue
		}
		s.budget--
		s.visited++
		stat := statOf(info)
		if info.IsDir() && s.noEntry.Holds(path, core.FilesystemID{Device: stat.Device, Inode: stat.Inode}) {
			s.limited = true
			s.note(noentry.Reason)
			continue
		}
		inGit := gitDir
		switch {
		case inGit == "" && name == ".git" && info.IsDir():
			inGit = path
		case inGit != "" && info.IsDir() && isGitDir(path):
			// A linked-worktree or submodule Git directory nested in this one.
			inGit = path
		}
		counts := true
		if inGit != "" {
			rel, err := filepath.Rel(inGit, path)
			counts = err != nil || !bookkeeping(rel)
		}
		if counts && info.ModTime().After(s.newest) {
			s.newest = info.ModTime()
		}
		s.bytes += info.Size()

		if info.Mode()&fs.ModeSymlink != 0 || !info.IsDir() {
			continue
		}
		if stat.Known && stat.Device != s.device && !s.crossFilesystem {
			s.blind = true
			s.note(fmt.Sprintf("stopped at mount boundary %s", path))
			continue
		}
		s.walkIn(ctx, path, depth+1, inGit)
	}
}

type rootDevice struct {
	device uint64
	known  bool
	err    error
}

func statRootDevice(path string) rootDevice {
	info, err := os.Lstat(path)
	if err != nil {
		return rootDevice{err: err}
	}
	stat := statOf(info)
	return rootDevice{device: stat.Device, known: stat.Known}
}
