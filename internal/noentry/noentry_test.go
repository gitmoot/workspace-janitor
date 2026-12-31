package noentry

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/gitmoot/workspace-janitor/internal/core"
)

func TestMountAliases(t *testing.T) {
	const info = `22 1 8:1 / / rw - ext4 /dev/a rw
30 22 8:2 / /data rw - ext4 /dev/b rw
40 22 8:2 /cases/held /srv/whole rw - ext4 /dev/b rw
41 22 8:2 /cases/held/deep /srv/part rw - ext4 /dev/b rw
42 22 8:2 /cases /srv/with\040parent rw - ext4 /dev/b rw
43 22 8:2 /other /srv/other rw - ext4 /dev/b rw
44 22 8:3 /cases/held /srv/foreign rw - ext4 /dev/c rw
`
	got := mountAliases([]string{"/data/cases/held"}, info)
	slices.Sort(got)
	want := []string{"/data/cases/held", "/srv/part", "/srv/whole", "/srv/with parent/held"}
	if !slices.Equal(got, want) {
		t.Fatalf("aliases = %q, want %q", got, want)
	}
}

func TestLeadsFollowsLinksUpToTheListedDirectory(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	held, open := filepath.Join(root, "real", "held"), filepath.Join(root, "open")
	for _, dir := range []string{filepath.Join(held, "deep"), open} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{"parent": "real", "chain": "parent/held/deep", "free": "open"} {
		if err := os.Symlink(target, filepath.Join(root, link)); err != nil {
			t.Fatal(err)
		}
	}
	// Listed through a symlinked parent; asked for by its real path and back.
	guard := New([]string{filepath.Join(root, "parent", "held")})
	for path, want := range map[string]bool{
		held: true, filepath.Join(held, "missing"): true, filepath.Join(root, "chain"): true,
		filepath.Join(root, "parent", "held", "deep"): true, filepath.Join(open, "..", "chain"): true,
		open: false, filepath.Join(root, "free"): false, filepath.Join(root, "real"): false, filepath.Join(root, "missing"): false,
	} {
		if got := guard.Leads(path); got != want {
			t.Errorf("Leads(%s) = %t, want %t", path, got, want)
		}
	}
	if !guard.Overlaps(filepath.Join(root, "real")) || guard.Overlaps(open) {
		t.Error("Overlaps does not see the listed directory at its real path")
	}
	if (Guard{}).Holds(root, core.FilesystemID{}) || (Guard{}).Leads(held) {
		t.Error("the zero guard holds something")
	}
}
