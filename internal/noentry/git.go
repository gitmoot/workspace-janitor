package noentry

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const (
	// maxGitFileBytes bounds one Git pointer or configuration file.
	maxGitFileBytes = 1 << 20
	// maxGitIndexBytes bounds the index read for its submodules.
	maxGitIndexBytes = 256 << 20
	// maxGitDirs bounds the Git directories and object stores of one checkout.
	maxGitDirs = 4096
)

// LeadsGit reports whether Git, run in the checkout at dir, would open a
// listed directory: through .git, a gitdir pointer, the common directory, a
// link in its metadata, a path in its configuration, a submodule, another
// worktree of the repository or borrowed objects. It enters none of them. A
// .git file that is no usable pointer leads nowhere; Git cannot follow it
// either. A nested checkout that is no submodule is not looked for: finding it
// takes a walk of the whole checkout. docs/policy-reference.md names this
// limit.
func (g Guard) LeadsGit(dir string) bool { return g.GitChecker()(dir) }

// GitChecker returns LeadsGit for the checkouts of one scan. It examines what
// they share, the common directory with its objects, once per repository.
func (g Guard) GitChecker() func(dir string) bool {
	if g.Empty() {
		return func(string) bool { return false }
	}
	shared := map[string]bool{}
	return func(dir string) bool {
		w := newGitWalk(g)
		w.shared = shared
		return w.checkout(dir)
	}
}

// gitWalk follows every path of one repository's metadata. Its methods report
// whether one leads into a listed directory; what cannot be read or exceeds a
// bound may lead anywhere, so it counts.
type gitWalk struct {
	guard Guard
	seen  map[visit]bool
	// trees and sha256 hold, by Git directory, each core.worktree and whether
	// object names have 32 bytes.
	trees  map[string][]string
	sha256 map[string]bool
	// shared holds the finished verdict on each common directory; nil in the
	// walk that finds one.
	shared map[string]bool
}

// visit names one step of the walk by everything its verdict depends on.
type visit struct {
	kind             visitKind
	path             string
	gitDir, checkout string // what relative values are read against
}

type visitKind int

const (
	visitCheckout visitKind = iota
	visitGitDir
	visitInclude
	visitLinked
	visitObjects
	visitListed
)

func newGitWalk(g Guard) *gitWalk {
	return &gitWalk{guard: g, seen: map[visit]bool{}, trees: map[string][]string{}, sha256: map[string]bool{}}
}

// first reports whether v was not made yet; ok is false over the bound.
func (w *gitWalk) first(v visit) (first, ok bool) {
	if w.seen[v] {
		return false, true
	}
	w.seen[v] = true
	return true, len(w.seen) <= maxGitDirs
}

// checkout checks the repository of the working tree at dir and, through its
// index, every submodule Git would look into.
func (w *gitWalk) checkout(dir string) bool {
	dir, held := w.guard.follow(dir)
	if held {
		return true
	}
	marker := filepath.Join(dir, ".git")
	if first, ok := w.first(visit{kind: visitCheckout, path: dir}); !first || !ok {
		return !ok
	}
	if w.guard.Leads(marker) {
		return true
	}
	info, err := os.Lstat(marker)
	if err != nil {
		return false
	}
	if info.Mode().IsRegular() {
		lines, ok := w.lines(marker)
		if !ok || len(lines) == 0 {
			return false
		}
		target, ok := strings.CutPrefix(lines[0], "gitdir:")
		if marker = strings.TrimSpace(target); !ok || marker == "" {
			return false
		}
		marker = under(dir, marker)
	}
	if marker, held = w.guard.follow(marker); held || w.gitDir(marker, dir) {
		return true
	}
	submodules, ok := w.gitlinks(filepath.Join(marker, "index"), w.sha256[marker])
	if !ok {
		return true
	}
	for _, tree := range append([]string{dir}, w.trees[marker]...) {
		if tree, held = w.guard.follow(tree); held || w.guard.Leads(filepath.Join(tree, ".gitmodules")) {
			return true
		}
		for _, submodule := range submodules {
			if w.checkout(filepath.Join(tree, submodule)) {
				return true
			}
		}
	}
	return false
}

// gitDir checks one Git directory; checkout is its working tree when known.
func (w *gitWalk) gitDir(dir, checkout string) bool {
	dir, held := w.guard.follow(dir)
	if held || w.guard.contains(dir) {
		return true
	}
	// Relative values in its configuration depend on the checkout as well.
	if first, ok := w.first(visit{kind: visitGitDir, path: dir, checkout: checkout}); !first || !ok {
		return !ok
	}
	common := dir
	lines, ok := w.lines(filepath.Join(dir, "commondir"))
	if !ok {
		return true
	}
	if len(lines) != 0 {
		if common, held = w.guard.follow(under(dir, lines[0])); held {
			return true
		}
	}
	config := gitConfig{gitDir: dir, checkout: checkout}
	if common != dir && (w.links(dir, followedApart...) || w.modules(filepath.Join(dir, "modules"))) ||
		w.config(filepath.Join(common, "config"), config) || w.config(filepath.Join(dir, "config.worktree"), config) ||
		w.common(common) {
		return true
	}
	// Git changes to core.worktree and reads relative values from there.
	for _, tree := range w.trees[dir] {
		if tree, held = w.guard.follow(tree); held || w.gitDir(dir, tree) {
			return true
		}
	}
	return false
}

// followedApart names what links leaves to objects, modules and worktrees.
var followedApart = []string{"objects", "modules", "worktrees"}

// common checks what all checkouts of the repository at dir share, except
// its configuration, whose relative paths depend on the checkout.
func (w *gitWalk) common(dir string) bool {
	if w.shared == nil {
		return w.links(dir, followedApart...) || w.objects(filepath.Join(dir, "objects")) ||
			w.worktrees(filepath.Join(dir, "worktrees")) || w.modules(filepath.Join(dir, "modules"))
	}
	leads, known := w.shared[dir]
	if !known {
		// A walk of its own, so that the verdict does not depend on what this
		// checkout visited before.
		leads = newGitWalk(w.guard).common(dir)
		w.shared[dir] = leads
	}
	return leads
}

// links reports whether dir is, contains or, through a link at any depth,
// leads into a listed directory. Entries of dir named in skip are left out.
func (w *gitWalk) links(dir string, skip ...string) bool {
	dir, held := w.guard.follow(dir)
	return held || w.guard.contains(dir) || w.linksIn(dir, false, skip...)
}

// linksIn walks dir, which is resolved and contains no listed directory, and
// every directory linked from it. linked is set behind a link: such a
// directory may lie anywhere, so each counts against the bound.
func (w *gitWalk) linksIn(dir string, linked bool, skip ...string) bool {
	if linked {
		if first, ok := w.first(visit{kind: visitLinked, path: dir}); !first || !ok {
			return !ok
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return !errors.Is(err, os.ErrNotExist)
	}
	for _, entry := range entries {
		path := filepath.Join(dir, entry.Name())
		switch {
		case slices.Contains(skip, entry.Name()):
		case entry.IsDir():
			if w.linksIn(path, linked) {
				return true
			}
		case entry.Type()&os.ModeSymlink != 0:
			real, held := w.guard.follow(path)
			if held {
				return true
			}
			info, err := os.Stat(real)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil || info.IsDir() && (w.guard.contains(real) || w.linksIn(real, true)) {
				return true
			}
		}
	}
	return false
}

// gitConfig is what relative paths in a configuration file are read against.
type gitConfig struct{ gitDir, checkout string }

// config checks every value in a configuration file as a path: core.worktree,
// includes, exclude files, local remotes and so on. A value that is no path
// names nothing that exists.
func (w *gitWalk) config(path string, in gitConfig) bool {
	lines, ok := w.lines(path)
	if !ok {
		return true
	}
	for _, line := range lines {
		key, value, ok := gitSetting(line)
		switch {
		case !ok:
			return true
		case value == "" || strings.HasPrefix(value, "~/"): // Janitor runs Git without a home
			continue
		case value[0] == '~' || strings.HasPrefix(value, "%("):
			return true
		}
		value = strings.TrimPrefix(value, "file://")
		switch key {
		case "path": // [include] and [includeIf]
			included := under(path[:strings.LastIndexByte(path, '/')], value)
			if first, ok := w.first(visit{visitInclude, included, in.gitDir, in.checkout}); !ok || first && w.config(included, in) {
				return true
			}
			continue
		case "objectformat":
			w.sha256[in.gitDir] = strings.EqualFold(value, "sha256")
		case "worktree":
			// The configuration is read once for each checkout.
			if tree := under(in.gitDir, value); !slices.Contains(w.trees[in.gitDir], tree) {
				w.trees[in.gitDir] = append(w.trees[in.gitDir], tree)
			}
		}
		if w.guard.Overlaps(under(in.gitDir, value)) || in.checkout != "" && w.guard.Overlaps(under(in.checkout, value)) {
			return true
		}
	}
	return false
}

// gitSetting reads one configuration line. The key is in lower case, and
// empty for a line that sets nothing. ok is false for a value with an escape
// or a continued line, which is not interpreted.
func gitSetting(line string) (key, value string, ok bool) {
	if strings.HasPrefix(line, "[") { // a key may follow its section header
		quoted, end := false, -1
		for i := 1; i < len(line) && end < 0; i++ {
			switch c := line[i]; {
			case c == '\\' && quoted:
				i++
			case c == '"':
				quoted = !quoted
			case c == ']' && !quoted:
				end = i
			}
		}
		line = strings.TrimSpace(line[end+1:])
		if end < 0 {
			return "", "", false
		}
	}
	key, raw, found := strings.Cut(line, "=")
	if !found || strings.ContainsAny(key, "#;") {
		return "", "", true
	}
	var plain strings.Builder
	quoted := false
scan:
	for i := 0; i < len(raw); i++ {
		switch c := raw[i]; {
		case c == '\\':
			return "", "", false
		case c == '"':
			quoted = !quoted
		case (c == '#' || c == ';') && !quoted:
			break scan
		default:
			plain.WriteByte(c)
		}
	}
	return strings.ToLower(strings.TrimSpace(key)), strings.TrimSpace(plain.String()), true
}

func (w *gitWalk) objects(store string) bool {
	store, held := w.guard.follow(store)
	if held {
		return true
	}
	if first, ok := w.first(visit{kind: visitObjects, path: store}); !first || !ok {
		return !ok
	}
	if w.links(store) {
		return true
	}
	lines, ok := w.lines(filepath.Join(store, "info", "alternates"))
	if !ok {
		return true
	}
	for _, line := range lines {
		// A quoted path may hold escapes; it is not interpreted.
		if line[0] == '"' || line[0] != '#' && w.objects(under(store, line)) {
			return true
		}
	}
	return false
}

// gitlinks lists the submodules in an index, none when it does not exist. ok
// is false for one that cannot be read whole, such as a split index.
func (w *gitWalk) gitlinks(path string, sha256 bool) (names []string, ok bool) {
	if w.guard.Leads(path) {
		return nil, false
	}
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, true
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxGitIndexBytes {
		return nil, false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	hash := 20
	if sha256 {
		hash = 32
	}
	return parseGitlinks(data, hash)
}

// parseGitlinks reads the index format of gitformat-index(5), versions 2 to 4.
func parseGitlinks(data []byte, hash int) (names []string, ok bool) {
	if len(data) < 12+hash || string(data[:4]) != "DIRC" {
		return nil, false
	}
	version, count := binary.BigEndian.Uint32(data[4:]), binary.BigEndian.Uint32(data[8:])
	if version < 2 || version > 4 {
		return nil, false
	}
	data = data[12 : len(data)-hash]
	var name []byte
	for ; count > 0; count-- {
		fixed := 40 + hash + 2
		if len(data) < fixed {
			return nil, false
		}
		mode := binary.BigEndian.Uint32(data[24:])
		if data[fixed-2]&0x40 != 0 { // extended flags
			fixed += 2
		}
		if len(data) < fixed {
			return nil, false
		}
		rest, keep := data[fixed:], 0
		if version == 4 { // the name replaces the end of the one before
			strip, size := 0, 0
			for more := true; more; size++ {
				if size == len(rest) || size > 4 {
					return nil, false
				}
				if size > 0 {
					strip++
				}
				strip = strip<<7 | int(rest[size]&0x7f)
				more = rest[size]&0x80 != 0
			}
			if rest = rest[size:]; strip > len(name) {
				return nil, false
			}
			keep = len(name) - strip
		}
		end := bytes.IndexByte(rest, 0)
		if end < 0 {
			return nil, false
		}
		name = append(name[:keep], rest[:end]...)
		if version == 4 {
			data = rest[end+1:]
		} else {
			size := (fixed + end + 8) &^ 7
			if size > len(data) {
				return nil, false
			}
			data = data[size:]
		}
		if mode&0o170000 == 0o160000 {
			names = append(names, string(name))
		}
	}
	for len(data) >= 8 {
		size := uint64(binary.BigEndian.Uint32(data[4:]))
		if string(data[:4]) == "link" || size > uint64(len(data)-8) {
			return nil, false
		}
		data = data[8+size:]
	}
	return names, true
}

// worktrees checks where the repository's linked worktrees lie: Git examines
// each one when it lists them.
func (w *gitWalk) worktrees(dir string) bool {
	names, ok := w.dirs(dir)
	if !ok {
		return true
	}
	for _, name := range names {
		lines, ok := w.lines(filepath.Join(dir, name, "gitdir"))
		if !ok || w.links(filepath.Join(dir, name)) || len(lines) != 0 && w.guard.Leads(under(filepath.Join(dir, name), lines[0])) {
			return true
		}
	}
	return false
}

// modules checks every submodule's own Git directory below dir. A submodule
// name may hold slashes, so one without a HEAD is only a parent.
func (w *gitWalk) modules(dir string) bool {
	names, ok := w.dirs(dir)
	if !ok {
		return true
	}
	for _, name := range names {
		child := filepath.Join(dir, name)
		_, err := os.Lstat(filepath.Join(child, "HEAD"))
		switch {
		case errors.Is(err, os.ErrNotExist):
			if w.modules(child) {
				return true
			}
		case err != nil || w.gitDir(child, ""):
			return true
		}
	}
	return false
}

// dirs lists the directories in dir, none when it does not exist. ok is false
// when it cannot be listed without entering a listed directory.
func (w *gitWalk) dirs(dir string) (names []string, ok bool) {
	if w.guard.Leads(dir) {
		return nil, false
	}
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, true
	}
	if err != nil {
		return nil, false
	}
	for _, entry := range entries {
		path := filepath.Join(dir, entry.Name())
		if entry.Type().IsRegular() {
			continue
		}
		if _, bounded := w.first(visit{kind: visitListed, path: path}); !bounded || w.guard.Leads(path) {
			return nil, false
		}
		names = append(names, entry.Name())
	}
	return names, true
}

// under is path, read against base when it is relative. It keeps "..", which
// means another directory behind a link: only the guard's follow resolves the
// result, and nothing may be joined to it before that.
func under(base, path string) string {
	if filepath.IsAbs(path) {
		return path
	}
	return base + "/" + path
}

// lines reads the non-empty lines of a small Git file; a file that does not
// exist has none.
func (w *gitWalk) lines(path string) ([]string, bool) {
	if w.guard.Leads(path) {
		return nil, false
	}
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, true
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxGitFileBytes {
		return nil, false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	var lines []string
	for _, line := range strings.Split(string(data), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	return lines, true
}
