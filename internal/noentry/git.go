package noentry

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

const (
	// maxPointerBytes bounds one Git pointer file.
	maxPointerBytes = 64 << 10
	// maxGitStores bounds one repository's chain of alternates.
	maxGitStores = 64
)

// LeadsGit reports whether Git, run in the checkout at dir, would read a
// listed directory as its history: through .git, a gitdir pointer, the common
// directory or borrowed objects. It enters none of them. A .git file that is
// no usable pointer leads nowhere; Git cannot follow it either.
func (g Guard) LeadsGit(dir string) bool {
	if g.Empty() {
		return false
	}
	marker := filepath.Join(dir, ".git")
	if g.Leads(marker) {
		return true
	}
	info, err := os.Lstat(marker)
	if err != nil {
		return false
	}
	if info.Mode().IsRegular() {
		lines, ok := pointerLines(marker)
		if !ok || len(lines) == 0 {
			return false
		}
		target, ok := strings.CutPrefix(lines[0], "gitdir:")
		if marker = strings.TrimSpace(target); !ok || marker == "" {
			return false
		}
		if !filepath.IsAbs(marker) {
			marker = filepath.Join(dir, marker)
		}
	}
	return g.leadsStore(marker)
}

// leadsStore is LeadsGit for the Git directory itself. A pointer in it that
// cannot be read may lead anywhere, so it counts.
func (g Guard) leadsStore(gitDir string) bool {
	if g.Leads(gitDir) {
		return true
	}
	common := gitDir
	lines, ok := pointerLines(filepath.Join(gitDir, "commondir"))
	if !ok {
		return true
	}
	if len(lines) != 0 {
		if common = lines[0]; !filepath.IsAbs(common) {
			common = filepath.Join(gitDir, common)
		}
	}
	if g.Leads(common) || g.Below(common) {
		return true
	}
	for _, name := range []string{"refs", "modules"} {
		if g.Leads(filepath.Join(common, name)) {
			return true
		}
	}
	stores, seen := []string{filepath.Join(common, "objects")}, map[string]bool{}
	for len(stores) != 0 {
		store := stores[0]
		stores = stores[1:]
		if seen[store] {
			continue
		}
		seen[store] = true
		if len(seen) > maxGitStores || g.Leads(store) || g.Below(store) {
			return true
		}
		lines, ok := pointerLines(filepath.Join(store, "info", "alternates"))
		if !ok {
			return true
		}
		for _, line := range lines {
			if strings.HasPrefix(line, "#") {
				continue
			}
			if !filepath.IsAbs(line) {
				line = filepath.Join(store, line)
			}
			stores = append(stores, line)
		}
	}
	return false
}

// pointerLines reads the non-empty lines of a small Git pointer file; a file
// that does not exist has none.
func pointerLines(path string) ([]string, bool) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, true
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxPointerBytes {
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
