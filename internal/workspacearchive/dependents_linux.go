//go:build linux

package workspacearchive

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/gitmoot/workspace-janitor/internal/core"
	"github.com/gitmoot/workspace-janitor/internal/noentry"
	"golang.org/x/sys/unix"
)

// pointer is one record that can make a tree a dependency of something
// outside it: a symlink (with every path its chain reaches and its lexical
// target), a gitdir file target or an object alternates target.
type pointer struct {
	path    string
	what    string
	target  string
	reaches []string
	// unresolved is set for a symlink chain that could not be followed to
	// its end; such a link may reach anything, so it is a dependent of every
	// tree it lies outside of.
	unresolved string
}

// DependentIndex is a snapshot of every dependent pointer under a set of
// search roots, taken by one bounded walk per root with the same rules as the
// per-tree dependent scan: same filesystem as the root, the same depth bound,
// symlinks followed as the kernel would, `.git` gitdir files and
// objects/info/alternates. Many trees can then be checked against one walk.
// A walk that failed or exceeded its bound refuses every tree.
type DependentIndex struct {
	pointers []pointer
	err      error
}

// Err reports why the index could not be completed; it then refuses every
// tree.
func (x *DependentIndex) Err() error { return x.err }

// BuildDependentIndex walks every search root once, visiting at most limit
// entries in total. A search root inside another one is walked only as its
// own root, which reaches deeper than the outer walk would. Directories
// noEntry holds are not opened, so pointers inside them are not indexed.
func BuildDependentIndex(ctx context.Context, roots []string, limit int, noEntry noentry.Guard) *DependentIndex {
	index := &DependentIndex{}
	if len(roots) == 0 {
		index.err = errors.New("external dependent scan requires at least one search root")
		return index
	}
	walk := indexWalk{index: index, limit: limit, noEntry: noEntry, roots: make(map[string]bool, len(roots))}
	unique := make([]string, 0, len(roots))
	for _, root := range roots {
		if root = filepath.Clean(root); !walk.roots[root] {
			walk.roots[root] = true
			unique = append(unique, root)
		}
	}
	for _, root := range unique {
		if noEntry.Leads(root) {
			continue
		}
		dir, err := openDirectory(root)
		if err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			index.err = fmt.Errorf("dependent index of %s: %w", root, err)
			return index
		}
		rootState, err := fstate(dir)
		if err == nil {
			err = walk.directory(ctx, dir, root, rootState.id.Device, 0)
		}
		dir.Close()
		if err != nil {
			index.err = fmt.Errorf("dependent index of %s: %w", root, err)
			return index
		}
	}
	return index
}

// indexWalk is the state one BuildDependentIndex call shares between roots.
type indexWalk struct {
	index   *DependentIndex
	roots   map[string]bool
	visited int
	limit   int
	noEntry noentry.Guard
}

// typedName is one directory entry with the file type its directory records.
type typedName struct {
	name string
	kind uint32 // unix.S_IF*, or 0 when the filesystem does not say
}

// readTypedNames lists dir with file types, so that a walk need not stat
// every regular file.
func readTypedNames(dir *os.File, limit int) ([]typedName, error) {
	if _, err := dir.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	const header = 19 // d_ino, d_off, d_reclen, d_type
	var entries []typedName
	buf := make([]byte, 32<<10)
	for {
		n, err := unix.Getdents(int(dir.Fd()), buf)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read directory: %w", err)
		}
		if n == 0 {
			return entries, nil
		}
		for rest := buf[:n]; len(rest) > 0; {
			size := 0
			if len(rest) > header {
				size = int(binary.NativeEndian.Uint16(rest[16:]))
			}
			if size <= header || size > len(rest) {
				return nil, errors.New("read directory: malformed entry")
			}
			name, _, _ := bytes.Cut(rest[header:size], []byte{0})
			// DT_* is the S_IF* type shifted down by 12 bits.
			kind := uint32(rest[18]) << 12
			rest = rest[size:]
			if string(name) == "." || string(name) == ".." {
				continue
			}
			if entries = append(entries, typedName{string(name), kind}); len(entries) > limit {
				return nil, fmt.Errorf("directory listing exceeds the %d-entry bound", limit)
			}
		}
	}
}

func (w *indexWalk) directory(ctx context.Context, dir *os.File, dirAbs string, device uint64, depth int) error {
	x := w.index
	entries, err := readTypedNames(dir, w.limit)
	if err != nil {
		return err
	}
	fd := int(dir.Fd())
	isAlternatesDir := filepath.Base(dirAbs) == "info" && filepath.Base(filepath.Dir(dirAbs)) == "objects"
	for _, entry := range entries {
		name := entry.name
		if err := ctx.Err(); err != nil {
			return err
		}
		w.visited++
		if w.visited > w.limit {
			return fmt.Errorf("exceeded the %d-entry dependent index bound; raise limits.dependent_index_max_entries", w.limit)
		}
		pointerFile := name == ".git" || isAlternatesDir && name == "alternates"
		if entry.kind == unix.S_IFREG && !pointerFile || entry.kind == unix.S_IFDIR && depth+1 >= dependentDepth {
			continue
		}
		path := filepath.Join(dirAbs, name)
		st, err := statxAt(fd, name, 0)
		if err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			return err
		}
		switch st.kind() {
		case unix.S_IFLNK:
			target, err := readlinkAt(fd, name)
			if err != nil {
				return err
			}
			record := pointer{path: path, what: "symlink", target: target}
			reached, err := resolveLink(path, target, w.noEntry)
			if err != nil {
				record.unresolved = err.Error()
			} else {
				lexical := target
				if !filepath.IsAbs(lexical) {
					lexical = filepath.Join(dirAbs, lexical)
				}
				record.reaches = append(reached, filepath.Clean(lexical))
			}
			x.pointers = append(x.pointers, record)
		case unix.S_IFREG:
			if !pointerFile {
				continue
			}
			data, err := readSmall(dir, name)
			if err != nil {
				return fmt.Errorf("read %s: %w", path, err)
			}
			if name == "alternates" {
				for _, target := range alternateTargets(data, filepath.Dir(dirAbs)) {
					x.pointers = append(x.pointers, pointer{path: path, what: "alternates", target: target, reaches: []string{target}})
				}
			} else if target, ok := gitdirTarget(data, dirAbs); ok {
				x.pointers = append(x.pointers, pointer{path: path, what: "gitdir", target: target, reaches: []string{target}})
			}
		case unix.S_IFDIR:
			if depth+1 >= dependentDepth || st.id.Device != device || w.roots[path] || w.noEntry.Holds(path, st.id) {
				continue
			}
			child, err := openChild(dir, name, unix.O_RDONLY|unix.O_DIRECTORY)
			if err != nil {
				return err
			}
			err = w.directory(ctx, child, path, device, depth+1)
			child.Close()
			if err != nil {
				return err
			}
		}
	}
	return nil
}

// dependents reports the indexed pointers outside source that reach into it,
// with the same wording and the same refusal of unresolvable links as the
// per-tree scan.
func (x *DependentIndex) dependents(source string) error {
	if x.err != nil {
		return x.err
	}
	var hits []string
	hit := func(detail string) {
		if len(hits) < maxReported {
			hits = append(hits, detail)
		}
	}
	for _, record := range x.pointers {
		if core.PathWithin(record.path, source) {
			continue
		}
		if record.unresolved != "" {
			hit(fmt.Sprintf("symlink %s -> %s cannot be resolved: %s", record.path, record.target, record.unresolved))
			continue
		}
		for _, p := range record.reaches {
			if !core.PathWithin(p, source) {
				continue
			}
			if record.what == "symlink" {
				hit(fmt.Sprintf("symlink %s -> %s reaches %s", record.path, record.target, p))
			} else {
				hit(fmt.Sprintf("%s %s -> %s", record.what, record.path, record.target))
			}
			break
		}
	}
	if len(hits) > 0 {
		return fmt.Errorf("external dependents keep %s local: %s", source, strings.Join(hits, "; "))
	}
	return nil
}

// dependents runs the dependent check for source: against the shared index
// when the scope carries one, otherwise by walking the search roots.
func (s Scope) dependents(ctx context.Context, source string) error {
	if s.Dependents != nil {
		return s.Dependents.dependents(source)
	}
	return externalDependents(ctx, source, s.SearchRoots, s.limit(), s.NoEntry)
}
