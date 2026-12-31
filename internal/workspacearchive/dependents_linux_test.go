//go:build linux

package workspacearchive

import (
	"context"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gitmoot/workspace-janitor/internal/noentry"
	"golang.org/x/sys/unix"
)

// dependentFixture builds one search root holding six trees and, outside all
// of them, a pointer of each kind into exactly one tree.
func dependentFixture(t *testing.T) (root string, refused map[string]bool) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	refused = map[string]bool{}
	for _, name := range []string{"direct", "chained", "through-dir", "gitdir", "alternates", "clean"} {
		tree := filepath.Join(root, name)
		write(t, filepath.Join(tree, "sub", "data"), []byte(name+"\n"), 0o644)
		refused[tree] = name != "clean"
	}
	links := filepath.Join(root, "links")
	if err := os.MkdirAll(links, 0o755); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, filepath.Join(root, "direct", "sub"), filepath.Join(links, "direct"))
	mustSymlink(t, filepath.Join(links, "chain-2"), filepath.Join(links, "chain-1"))
	mustSymlink(t, filepath.Join(root, "chained"), filepath.Join(links, "chain-2"))
	mustSymlink(t, filepath.Join(root, "through-dir"), filepath.Join(links, "alias"))
	mustSymlink(t, filepath.Join(links, "alias", "sub", "data"), filepath.Join(links, "via-alias"))
	write(t, filepath.Join(root, "repo", ".git"), []byte("gitdir: "+filepath.Join(root, "gitdir", "admin")+"\n"), 0o644)
	write(t, filepath.Join(root, "repo2", "objects", "info", "alternates"), []byte(filepath.Join(root, "alternates", "objects")+"\n"), 0o644)
	return root, refused
}

// The shared index reaches the same verdict as the per-tree walk for every
// pointer kind: a symlink straight into a tree, a chain ending in it, a link
// through a symlinked directory, a gitdir file and an alternates file each
// refuse exactly the tree they reach, and an unreferenced tree passes.
func TestDependentIndexMatchesPerTreeScan(t *testing.T) {
	ctx := context.Background()
	root, refused := dependentFixture(t)
	index := BuildDependentIndex(ctx, []string{root}, 1000, noentry.Guard{})
	for tree, want := range refused {
		indexed := index.dependents(tree)
		walked := externalDependents(ctx, tree, []string{root}, 1000, noentry.Guard{})
		if (indexed != nil) != want {
			t.Errorf("%s: index verdict %v, want refused=%t", tree, indexed, want)
		}
		if (walked != nil) != (indexed != nil) {
			t.Errorf("%s: index verdict %v differs from per-tree walk %v", tree, indexed, walked)
		}
	}
}

// One index walk covers trees whose separate per-tree walks would each exceed
// the per-tree bound.
func TestDependentIndexFitsWhereManyPerTreeWalksExceedTheirBound(t *testing.T) {
	ctx := context.Background()
	root, refused := dependentFixture(t)
	clean := filepath.Join(root, "clean")
	if refused[clean] {
		t.Fatal("fixture marks the clean tree refused")
	}
	if err := externalDependents(ctx, clean, []string{root}, 10, noentry.Guard{}); err == nil || !strings.Contains(err.Error(), "bound") {
		t.Fatalf("per-tree walk with a small bound: %v", err)
	}
	if err := BuildDependentIndex(ctx, []string{root}, 1000, noentry.Guard{}).dependents(clean); err != nil {
		t.Fatalf("index refused an unreferenced tree: %v", err)
	}
}

// The directory reader decodes kernel records itself: whatever the name length
// or bytes, it must list exactly what os.ReadDir lists, with the same types. A
// dropped entry would hide a dependent.
func TestReadTypedNamesMatchesReadDir(t *testing.T) {
	root := t.TempDir()
	random := rand.New(rand.NewSource(409))
	for i := range 500 {
		name := make([]byte, 1+i%255)
		for j := range name {
			for name[j] == 0 || name[j] == '/' {
				name[j] = byte(random.Intn(256))
			}
		}
		if string(name) == "." || string(name) == ".." {
			continue
		}
		path := root + "/" + string(name)
		if _, err := os.Lstat(path); err == nil {
			continue
		}
		var err error
		switch i % 3 {
		case 0:
			err = os.WriteFile(path, nil, 0o600)
		case 1:
			err = os.Mkdir(path, 0o700)
		default:
			err = os.Symlink("target", path)
		}
		if err != nil {
			t.Fatalf("%q: %v", name, err)
		}
	}
	listed, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]os.FileMode{}
	for _, entry := range listed {
		want[entry.Name()] = entry.Type()
	}
	dir, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	got, err := readTypedNames(dir, 1000)
	if err != nil || len(got) != len(want) || len(got) < 400 {
		t.Fatalf("read %d entries, os.ReadDir %d: %v", len(got), len(want), err)
	}
	types := map[uint32]os.FileMode{unix.S_IFREG: 0, unix.S_IFDIR: os.ModeDir, unix.S_IFLNK: os.ModeSymlink}
	for _, entry := range got {
		mode, known := types[entry.kind]
		if listed, ok := want[entry.name]; !ok || entry.kind != 0 && (!known || mode != listed) {
			t.Errorf("%q: kind %o, os.ReadDir says %v (listed %t)", entry.name, entry.kind, listed, ok)
		}
	}
	if _, err := readTypedNames(dir, 100); err == nil {
		t.Error("a listing over its bound was accepted")
	}
}

// A search root inside another one is walked once, not once per root, and
// still reaches the full depth below itself.
func TestDependentIndexWalksNestedRootsOnce(t *testing.T) {
	root := t.TempDir()
	nested := filepath.Join(root, "nested")
	target := filepath.Join(root, "target")
	write(t, filepath.Join(target, "data"), []byte("x\n"), 0o644)
	deep := filepath.Join(nested, "1", "2", "3", "4", "5")
	for i := range 20 {
		write(t, filepath.Join(nested, fmt.Sprintf("file-%d", i)), []byte("x\n"), 0o644)
	}
	write(t, filepath.Join(deep, "keep"), []byte("x\n"), 0o644)
	mustSymlink(t, target, filepath.Join(deep, "link"))
	// 30 entries in all; walking nested twice would visit more than 50.
	index := BuildDependentIndex(context.Background(), []string{root, nested, root}, 32, noentry.Guard{})
	if index.Err() != nil {
		t.Fatalf("nested roots were counted more than once: %v", index.Err())
	}
	if err := index.dependents(target); err == nil || !strings.Contains(err.Error(), "external dependents keep") {
		t.Fatalf("link six levels below the nested root was missed: %v", err)
	}
}

// An index whose walk exceeds its own bound refuses every tree, never
// reporting "no dependents".
func TestDependentIndexOverItsBoundRefusesEveryTree(t *testing.T) {
	root, refused := dependentFixture(t)
	// The root lists 9 names, so the listing fits and the total walk does not.
	index := BuildDependentIndex(context.Background(), []string{root}, 12, noentry.Guard{})
	for tree := range refused {
		if err := index.dependents(tree); err == nil || !strings.Contains(err.Error(), "dependent index bound") {
			t.Errorf("%s: over-bound index verdict %v", tree, err)
		}
	}
}

// The refusal is certain, so it comes before anything of the tree is read:
// here the tree is not even there.
func TestInspectRefusesAFailedIndexBeforeTheTree(t *testing.T) {
	f := newFixture(t)
	f.scope.Dependents = BuildDependentIndex(context.Background(), f.scope.SearchRoots, 1, noentry.Guard{})
	if _, err := Inspect(context.Background(), f.rule, f.scope); err == nil || !strings.Contains(err.Error(), "dependent index") {
		t.Fatalf("failed index did not refuse first: %v", err)
	}
}

// An unresolvable symlink outside a tree may reach it, so it refuses every
// tree it lies outside, exactly like the per-tree walk.
func TestDependentIndexRefusesUnresolvableLinks(t *testing.T) {
	ctx := context.Background()
	root, refused := dependentFixture(t)
	loop := filepath.Join(root, "links", "loop")
	mustSymlink(t, loop, loop)
	index := BuildDependentIndex(ctx, []string{root}, 1000, noentry.Guard{})
	for tree := range refused {
		indexed := index.dependents(tree)
		if indexed == nil || !strings.Contains(indexed.Error(), "cannot be resolved") {
			t.Errorf("%s: index ignored an unresolvable link: %v", tree, indexed)
		}
		if walked := externalDependents(ctx, tree, []string{root}, 1000, noentry.Guard{}); walked == nil {
			t.Errorf("%s: per-tree walk ignored an unresolvable link", tree)
		}
	}
}
