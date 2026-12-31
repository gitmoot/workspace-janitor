//go:build linux

package workspacearchive

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gitmoot/workspace-janitor/internal/core"
	"github.com/gitmoot/workspace-janitor/internal/noentry"
)

// A link inside a held directory is the witness: a walk that lists the
// directory finds it, one that stays out does not. Listing the directory
// through a symlinked parent must hold it at its real path too.
func TestDependentSearchStaysOutOfHeldDirectory(t *testing.T) {
	ctx := context.Background()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tree, held := filepath.Join(root, "tree"), filepath.Join(root, "seat", "held")
	write(t, filepath.Join(tree, "data"), []byte("x\n"), 0o644)
	if err := os.MkdirAll(filepath.Join(held, "deep"), 0o755); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, tree, filepath.Join(held, "deep", "link"))
	mustSymlink(t, tree, filepath.Join(held, "link"))
	mustSymlink(t, filepath.Join(root, "seat"), filepath.Join(root, "alias"))

	if err := BuildDependentIndex(ctx, []string{root}, 1000, noentry.Guard{}).dependents(tree); err == nil {
		t.Fatal("control: the index did not find the link without a held directory")
	}
	if err := externalDependents(ctx, tree, []string{root}, 1000, noentry.Guard{}); err == nil {
		t.Fatal("control: the per-tree walk did not find the link without a held directory")
	}
	for _, listed := range []string{held, filepath.Join(root, "alias", "held")} {
		guard := noentry.New([]string{listed})
		// Met on the way down, and named as a search root of its own.
		for _, roots := range [][]string{{root}, {root, held}} {
			index := BuildDependentIndex(ctx, roots, 1000, guard)
			if index.Err() != nil {
				t.Fatal(index.Err())
			}
			for _, p := range index.pointers {
				if core.PathWithin(p.path, held) {
					t.Errorf("listed as %s, roots %v: the index read %s", listed, roots, p.path)
				}
			}
			if err := externalDependents(ctx, tree, roots, 1000, guard); err != nil {
				t.Errorf("listed as %s, roots %v: the per-tree walk read the held directory: %v", listed, roots, err)
			}
		}
	}
}

// A unit that contains a held directory is refused before it is walked, and
// the walk itself refuses one that appears under it.
func TestArchiveRefusesUnitWithHeldDirectory(t *testing.T) {
	f := newFixture(t)
	f.populate(t)
	held := filepath.Join(f.source, "sub", "nested")
	f.scope.NoEntry = noentry.New([]string{held})
	if _, err := Inspect(context.Background(), f.rule, f.scope); err == nil || !strings.Contains(err.Error(), noentry.Reason) {
		t.Fatalf("inspect = %v, want a never_enter refusal", err)
	}
	dir, err := openDirectory(f.source)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	walk, err := scanTree(context.Background(), dir, f.source, nil, 1000, false, true, false, f.scope.NoEntry)
	if err != nil {
		t.Fatal(err)
	}
	if err := walk.err(); err == nil || !strings.Contains(err.Error(), noentry.Reason) {
		t.Fatalf("walk = %v, want a never_enter refusal", err)
	}
}

// The tree itself is open, but its Git history lies in a held directory; the
// member walk cannot see that, and bundling would read it.
func TestArchiveRefusesUnitWithHeldGitHistory(t *testing.T) {
	f := newFixture(t)
	f.populate(t)
	history := filepath.Join(f.home, "history", "worktrees", "released")
	write(t, filepath.Join(history, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644)
	write(t, filepath.Join(f.source, ".git"), []byte("gitdir: "+history+"\n"), 0o644)
	f.scope.NoEntry = noentry.New([]string{filepath.Join(f.home, "history")})
	if _, err := Inspect(context.Background(), f.rule, f.scope); err == nil || !strings.Contains(err.Error(), noentry.Reason) {
		t.Fatalf("inspect = %v, want a never_enter refusal", err)
	}
}

func TestSessionArtifactWalkStaysOutOfHeldDirectories(t *testing.T) {
	ctx := context.Background()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"closed/s1/f", "open/s2/f", "open/s3/f", "open/s3/held/f"} {
		write(t, filepath.Join(root, name), []byte("x\n"), 0o644)
	}
	// Listing this project would exceed the bound below and fail.
	for i := range 20 {
		write(t, filepath.Join(root, "closed", "file-"+string(rune('a'+i))), nil, 0o644)
	}
	r, err := OpenArtifactRoot(root, noentry.New([]string{
		filepath.Join(root, "closed"), filepath.Join(root, "open", "s2"), filepath.Join(root, "open", "s3", "held")}))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	sessions, err := r.Sessions(10)
	if err != nil || !slices.Equal(sessions, []string{"open/s3"}) {
		t.Fatalf("sessions = %v, %v; want only open/s3", sessions, err)
	}
	for _, held := range []string{"closed/s1", "open/s2"} {
		if _, _, err := r.ObserveSession(ctx, held, nil, 100); err == nil {
			t.Errorf("held session %s was observed", held)
		}
	}
	files, skips, err := r.ObserveSession(ctx, "open/s3", nil, 100)
	if err != nil || len(files) != 1 || files[0].Path != "open/s3/f" {
		t.Errorf("files = %+v, %v; want only open/s3/f", files, err)
	}
	if len(skips) != 1 || skips[0].Reason != noentry.Reason {
		t.Errorf("skips = %+v, want the held directory", skips)
	}
	if _, err := OpenArtifactRoot(root, noentry.New([]string{root})); err == nil {
		t.Error("a held root was opened")
	}
}

func TestScratchStaysOutOfHeldDirectory(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(root, "entry", "held", "f"), []byte("x\n"), 0o644)
	dir, err := OpenScratch(root, noentry.New([]string{filepath.Join(root, "entry", "held")}))
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	entry, err := dir.Observe(context.Background(), "entry", nil, 100)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(entry.Refusal, noentry.Reason) || entry.SizeBytes != 0 {
		t.Errorf("entry = %+v, want a refusal and no measured bytes", entry)
	}
}
