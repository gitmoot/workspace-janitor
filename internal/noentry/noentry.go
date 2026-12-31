// Package noentry answers which directories no janitor run may open
// (protect.never_enter). Every walker asks it before it opens a directory.
package noentry

import (
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/gitmoot/workspace-janitor/internal/core"
)

// Reason explains a refusal to open a listed directory.
const Reason = "protect.never_enter keeps every scan out of this directory"

// maxLinkHops matches the kernel's MAXSYMLINKS.
const maxLinkHops = 40

// Guard holds the listed directories. The zero value holds nothing.
type Guard struct {
	// paths are the directories as listed, with symlinks resolved, and at
	// every other place a bind mount shows them.
	paths []string
	ids   map[core.FilesystemID]struct{}
}

// New resolves the listed directories. One that does not exist is still held
// by its path.
func New(listed []string) Guard {
	var g Guard
	if len(listed) == 0 {
		return g
	}
	g.ids = make(map[core.FilesystemID]struct{}, len(listed))
	for _, path := range listed {
		g.add(filepath.Clean(path))
		if resolved, err := filepath.EvalSymlinks(path); err == nil {
			g.add(resolved)
		}
		if info, err := os.Stat(path); err == nil {
			if id, ok := identity(info); ok {
				g.ids[id] = struct{}{}
			}
		}
	}
	for _, alias := range mountAliases(g.paths, mountinfo()) {
		g.add(alias)
	}
	return g
}

// Empty reports whether no directory is listed.
func (g Guard) Empty() bool { return len(g.paths) == 0 }

func (g *Guard) add(path string) {
	if !slices.Contains(g.paths, path) {
		g.paths = append(g.paths, path)
	}
}

// Holds reports whether path is a listed directory or lies inside one. id is
// path's identity when the caller knows it.
func (g Guard) Holds(path string, id core.FilesystemID) bool {
	if _, ok := g.ids[id]; ok {
		return true
	}
	for _, held := range g.paths {
		if core.PathWithin(path, held) {
			return true
		}
	}
	return false
}

// Below reports whether a listed directory lies inside dir.
func (g Guard) Below(dir string) bool {
	for _, held := range g.paths {
		if held != dir && core.PathWithin(held, dir) {
			return true
		}
	}
	return false
}

// Overlaps reports whether walking dir could reach a listed directory.
func (g Guard) Overlaps(dir string) bool {
	return g.Holds(dir, core.FilesystemID{}) || g.Below(dir)
}

// Leads reports whether opening path, with symlinks followed as the kernel
// would, reaches a listed directory. It examines one component at a time and
// stops at the listed directory, so asking never enters it.
func (g Guard) Leads(path string) bool {
	if len(g.paths) == 0 {
		return false
	}
	dir, pending, hops := "/", path, 0
	for pending != "" {
		var part string
		part, pending, _ = strings.Cut(pending, "/")
		switch part {
		case "", ".":
			continue
		case "..":
			dir = filepath.Dir(dir)
			continue
		}
		next := filepath.Join(dir, part)
		if g.Holds(next, core.FilesystemID{}) {
			return true
		}
		info, err := os.Lstat(next)
		if err != nil {
			// The caller's own access ends here too.
			return false
		}
		if info.Mode()&os.ModeSymlink == 0 {
			if id, ok := identity(info); ok && g.Holds(next, id) {
				return true
			}
			dir = next
			continue
		}
		if hops++; hops > maxLinkHops {
			return false
		}
		target, err := os.Readlink(next)
		if err != nil {
			return false
		}
		if filepath.IsAbs(target) {
			dir = "/"
		}
		pending = target + "/" + pending
	}
	return false
}

type mount struct{ device, root, point string }

// mountAliases lists every other path at which the mounts in info
// (/proc/self/mountinfo) show one of paths or a part of it. It compares names
// only and touches no mount point.
func mountAliases(paths []string, info string) []string {
	var mounts []mount
	for _, line := range strings.Split(info, "\n") {
		if fields := strings.Fields(line); len(fields) > 4 {
			mounts = append(mounts, mount{fields[2], unescape(fields[3]), unescape(fields[4])})
		}
	}
	var aliases []string
	for _, path := range paths {
		var on *mount
		for i := range mounts {
			// The deepest mount point covers path; of two, the later one.
			if core.PathWithin(path, mounts[i].point) && (on == nil || len(mounts[i].point) >= len(on.point)) {
				on = &mounts[i]
			}
		}
		if on == nil {
			continue
		}
		inside := rebase(path, on.point, on.root)
		for _, m := range mounts {
			switch {
			case m.device != on.device:
			case core.PathWithin(inside, m.root):
				aliases = append(aliases, rebase(inside, m.root, m.point))
			case core.PathWithin(m.root, inside):
				aliases = append(aliases, m.point)
			}
		}
	}
	return aliases
}

// rebase moves path, which lies within from, to the same place within to.
func rebase(path, from, to string) string {
	rel, err := filepath.Rel(from, path)
	if err != nil {
		return path
	}
	return filepath.Join(to, rel)
}

// unescape undoes mountinfo's octal escapes for blanks and backslashes.
var unescape = strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace
