package collect

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gitmoot/workspace-janitor/internal/config"
	"github.com/gitmoot/workspace-janitor/internal/core"
)

// heldFixture is root/seat/{held/deep/SENTINEL,open/file} with 5000 bytes in
// the sentinel and 7 in the open file.
func heldFixture(t *testing.T) (root, seat, held string) {
	t.Helper()
	root = t.TempDir()
	seat = mustMkdir(t, filepath.Join(root, "seat"))
	held = mustMkdir(t, filepath.Join(seat, "held"))
	deep := mustMkdir(t, filepath.Join(held, "deep"))
	open := mustMkdir(t, filepath.Join(seat, "open"))
	for path, size := range map[string]int{filepath.Join(deep, "SENTINEL"): 5000, filepath.Join(open, "file"): 7} {
		if err := os.WriteFile(path, make([]byte, size), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root, seat, held
}

func neverEnterPolicy(paths ...string) *config.Policy {
	return &config.Policy{Protect: config.Protect{NeverEnter: paths}}
}

func runHeld(t *testing.T, opts Options) map[string]core.Entry {
	t.Helper()
	result, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	byPath := map[string]core.Entry{}
	for _, entry := range result.Entries {
		byPath[entry.Path] = entry
	}
	return byPath
}

func TestNeverEnterStopsMetadataWalk(t *testing.T) {
	root, _, held := heldFixture(t)
	opts := fixtureOptions(root)
	opts.Roots[0].MaxDepth = 5
	opts.WorktreePolicy = neverEnterPolicy(held)
	entries := runHeld(t, opts)
	if _, ok := entries[held]; !ok {
		t.Fatal("the held directory itself is missing from the inventory")
	}
	for path := range entries {
		if path != held && core.PathWithin(path, held) {
			t.Errorf("the walk listed %s inside the held directory", path)
		}
	}
	if entry := entries[held]; !entry.Protected() {
		t.Error("the held directory is not protected")
	}
	if _, ok := entries[filepath.Join(filepath.Dir(held), "open", "file")]; !ok {
		t.Error("the open sibling was not walked")
	}
}

func TestNeverEnterStopsDeepSize(t *testing.T) {
	root, seat, held := heldFixture(t)
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(held, alias); err != nil {
		t.Fatal(err)
	}
	for name, listed := range map[string]string{"by path": held, "by identity": alias} {
		t.Run(name, func(t *testing.T) {
			opts := fixtureOptions(root)
			opts.DeepSize = true
			opts.WorktreePolicy = neverEnterPolicy(listed)
			entry := runHeld(t, opts)[seat]
			if !entry.SizeIsDeep || !entry.SizeIsLowerBound {
				t.Fatalf("size of the parent is not marked as a lower bound: %+v", entry)
			}
			// held, open and file are seen; deep and SENTINEL are not.
			if !hasEvidenceDetail(entry, "deep_size_lower_bound", "3 entrie(s)") {
				t.Errorf("the held directory was entered: %+v", entry.Evidence)
			}
		})
	}
	t.Run("entry itself", func(t *testing.T) {
		opts := fixtureOptions(seat)
		opts.DeepSize = true
		opts.WorktreePolicy = neverEnterPolicy(held)
		if entry := runHeld(t, opts)[held]; entry.SizeIsDeep {
			t.Errorf("the held directory was measured: %+v", entry)
		}
	})
}

func TestNeverEnterKeepsGitOutOfCheckout(t *testing.T) {
	root, seat, held := heldFixture(t)
	mustMkdir(t, filepath.Join(seat, ".git"))
	opts := fixtureOptions(root)
	opts.Git = true
	opts.WorktreePolicy = neverEnterPolicy(held)
	entry := runHeld(t, opts)[seat]
	if entry.Git == nil || !entry.Git.Degraded || !strings.Contains(entry.Git.DegradedReason, "protect.never_enter") {
		t.Fatalf("Git ran in a checkout that contains a held directory: %+v", entry.Git)
	}
	if !entry.Protected() {
		t.Error("the uninspected checkout is not protected")
	}
}

// A default scan looks for a few fixed file names at the top of every
// directory; a held directory must not even be asked for those.
func TestNeverEnterStopsProjectMarkerProbe(t *testing.T) {
	root, seat, held := heldFixture(t)
	for _, dir := range []string{held, filepath.Join(seat, "open")} {
		if err := os.WriteFile(filepath.Join(dir, "go.mod"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	opts := fixtureOptions(seat)
	opts.ProjectMarkers = []string{"go.mod"}
	opts.WorktreePolicy = neverEnterPolicy(held)
	entries := runHeld(t, opts)
	if hasEvidenceDetail(entries[held], "project_marker", "go.mod") {
		t.Errorf("a file name was probed inside the held directory under %s", root)
	}
	if !hasEvidenceDetail(entries[filepath.Join(seat, "open")], "project_marker", "go.mod") {
		t.Error("the open sibling was not probed")
	}
}
