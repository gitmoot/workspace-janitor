package noentry

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const (
	// maxGitFileBytes bounds one Git pointer or configuration file.
	maxGitFileBytes = 1 << 20
	// maxGitDirs bounds the Git directories and object stores of one checkout.
	maxGitDirs = 4096
)

// LeadsGit reports whether Git, run in the checkout at dir, would open a
// listed directory: through .git, a gitdir pointer, the common directory, a
// path in its configuration, a submodule, another worktree of the repository
// or borrowed objects. It enters none of them. A .git file that is no usable
// pointer leads nowhere; Git cannot follow it either. A nested checkout
// that is no submodule is not looked for: finding it takes a walk of the whole
// checkout. docs/policy-reference.md names this limit.
func (g Guard) LeadsGit(dir string) bool {
	if g.Empty() {
		return false
	}
	marker := filepath.Join(dir, ".git")
	if first, ok := w.first(marker + "/"); !first || !ok {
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
		lines, ok := gitLines(marker)
		if !ok || len(lines) == 0 {
			return false
		}
		target, ok := strings.CutPrefix(lines[0], "gitdir:")
		if marker = strings.TrimSpace(target); !ok || marker == "" {
			return false
		}
		marker = under(dir, marker)
	}
	w := gitWalk{guard: g, checkout: dir, seen: map[string]bool{}}
	return w.gitDir(marker)
}

// gitWalk follows every path of one repository's metadata. Its methods report
// whether one leads into a listed directory; what cannot be read or exceeds a
// bound may lead anywhere, so it counts.
type gitWalk struct {
	guard    Guard
	checkout string
	seen     map[string]bool
}

// first reports whether path was not visited yet; ok is false over the bound.
func (w *gitWalk) first(path string) (first, ok bool) {
	if w.seen[path] {
		return false, true
	}
	w.seen[path] = true
	return true, len(w.seen) <= maxGitDirs
}

func (w *gitWalk) gitDir(dir string) bool {
	if first, ok := w.first(dir); !first || !ok {
		return !ok
	}
	if w.guard.Overlaps(dir) {
		return true
	}
	common := dir
	lines, ok := gitLines(filepath.Join(dir, "commondir"))
	if !ok {
		return true
	}
	if len(lines) != 0 {
		common = under(dir, lines[0])
	}
	if w.guard.Overlaps(common) || w.guard.Leads(filepath.Join(common, "refs")) {
		return true
	}
	return w.config(filepath.Join(common, "config"), dir) || w.config(filepath.Join(dir, "config.worktree"), dir) ||
		w.objects(filepath.Join(common, "objects")) || w.worktrees(filepath.Join(common, "worktrees")) ||
		w.modules(filepath.Join(common, "modules"))
}

// config checks every path in a configuration file: core.worktree, includes,
// exclude files and so on. Remote addresses are not opened by any command
// that only reads the checkout.
func (w *gitWalk) config(path, gitDir string) bool {
	if w.guard.Leads(path) {
		return true
	}
	lines, ok := gitLines(path)
	if !ok {
		return true
	}
	for _, line := range lines {
		key, value, found := strings.Cut(line, "=")
		if !found || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		// A key may follow its section header on the same line.
		key = strings.ToLower(strings.TrimSpace(key[strings.LastIndex(key, "]")+1:]))
		if key == "url" || key == "pushurl" || key == "fetch" || key == "push" {
			continue
		}
		value = strings.TrimSpace(strings.ReplaceAll(value, `"`, ""))
		if key != "worktree" && !strings.Contains(value, "/") {
			continue
		}
		if strings.Contains(value, `\`) {
			return true
		}
		// Janitor runs Git with the checkout as its home.
		if rest, ok := strings.CutPrefix(value, "~/"); ok {
			value = filepath.Join(w.checkout, rest)
		}
		if key == "path" { // [include] and [includeIf]
			included := under(filepath.Dir(path), value)
			if first, ok := w.first(included); !ok || first && w.config(included, gitDir) {
				return true
			}
			continue
		}
		if w.guard.Overlaps(under(gitDir, value)) || w.guard.Overlaps(under(w.checkout, value)) {
			return true
		}
	}
	return false
}

func (w *gitWalk) objects(store string) bool {
	if first, ok := w.first(store); !first || !ok {
		return !ok
	}
	if w.guard.Overlaps(store) {
		return true
	}
	lines, ok := gitLines(filepath.Join(store, "info", "alternates"))
	if !ok {
		return true
	}
	for _, line := range lines {
		if !strings.HasPrefix(line, "#") && w.objects(under(store, line)) {
			return true
		}
	}
	return false
}

// worktrees checks where the repository's linked worktrees lie: Git examines
// each one when it lists them.
func (w *gitWalk) worktrees(dir string) bool {
	names, ok := w.dirs(dir)
	if !ok {
		return true
	}
	for _, name := range names {
		lines, ok := gitLines(filepath.Join(dir, name, "gitdir"))
		if !ok || len(lines) != 0 && w.guard.Leads(under(filepath.Join(dir, name), lines[0])) {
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
		case err != nil || w.gitDir(child):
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
		if _, bounded := w.first(path + "/"); !bounded || w.guard.Leads(path) {
			return nil, false
		}
		names = append(names, entry.Name())
	}
	return names, true
}

// under is path, read against base when it is relative.
func under(base, path string) string {
	if filepath.IsAbs(path) {
		return path
	}
	return base + "/" + path
}

// gitLines reads the non-empty lines of a small Git file; a file that does
// not exist has none.
func gitLines(path string) ([]string, bool) {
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
