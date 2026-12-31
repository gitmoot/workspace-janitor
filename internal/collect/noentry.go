package collect

import (
	"os"

	"github.com/gitmoot/workspace-janitor/internal/core"
)

const neverEntered = "protect.never_enter keeps every scan out of this directory"

// NoEntry answers which directories no walk may open (protect.never_enter).
// The zero value holds nothing.
type NoEntry struct {
	paths []string
	// ids recognise a listed directory under another path, such as a bind mount.
	ids map[core.FilesystemID]struct{}
}

// NewNoEntry records the listed directories and their identities. One that
// cannot be stat'ed is still held by its path.
func NewNoEntry(paths []string) NoEntry {
	n := NoEntry{paths: paths}
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		if stat := statOf(info); stat.Known {
			if n.ids == nil {
				n.ids = make(map[core.FilesystemID]struct{}, len(paths))
			}
			n.ids[core.FilesystemID{Device: stat.Device, Inode: stat.Inode}] = struct{}{}
		}
	}
	return n
}

// Holds reports whether path is a listed directory or lies inside one.
func (n NoEntry) Holds(path string, id core.FilesystemID) bool {
	if _, ok := n.ids[id]; ok {
		return true
	}
	for _, held := range n.paths {
		if core.PathWithin(path, held) {
			return true
		}
	}
	return false
}

// Below reports whether a listed directory lies inside dir.
func (n NoEntry) Below(dir string) bool {
	for _, held := range n.paths {
		if held != dir && core.PathWithin(held, dir) {
			return true
		}
	}
	return false
}

// Overlaps reports whether walking dir could reach a listed directory.
func (n NoEntry) Overlaps(dir string) bool {
	return n.Holds(dir, core.FilesystemID{}) || n.Below(dir)
}
