package collect

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/gitmoot/workspace-janitor/internal/config"
	"github.com/gitmoot/workspace-janitor/internal/core"
	"github.com/gitmoot/workspace-janitor/internal/noentry"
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

func hasEvidenceDetail(entry core.Entry, signal, detail string) bool {
	for _, e := range entry.Evidence {
		if e.Signal == signal && strings.Contains(e.Detail, detail) {
			return true
		}
	}
	return false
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

// A root can be a listed directory itself: made at run time, or named in the
// policy by an alias that validation cannot see through.
func TestNeverEnterStopsAtTheRootItself(t *testing.T) {
	root, _, held := heldFixture(t)
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(held, alias); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct{ root, listed string }{
		"same path":               {held, held},
		"listed by an alias":      {held, alias},
		"root reached by an link": {alias, held},
		"root below it":           {filepath.Join(held, "deep"), held},
	} {
		opts := fixtureOptions(c.root)
		opts.WorktreePolicy = neverEnterPolicy(c.listed)
		result, err := Run(context.Background(), opts)
		if err != nil {
			t.Fatal(err)
		}
		if len(result.Entries) != 0 || result.ListingComplete {
			t.Errorf("%s: listed %d entries under %s, complete %t", name, len(result.Entries), root, result.ListingComplete)
		}
	}
}

// Git reads history wherever the checkout points, so each way into a held
// directory must stop Git from being asked; the same checkout without a held
// directory is the control.
func TestNeverEnterKeepsGitOutOfHeldHistory(t *testing.T) {
	requireGit(t)
	home := t.TempDir()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	outside := mustMkdir(t, filepath.Join(root, "outside"))
	repos := mustMkdir(t, filepath.Join(root, "repos"))
	main := newRepo(t, home, filepath.Join(outside, "main"))
	linked := filepath.Join(repos, "linked")
	git(t, home, main, "worktree", "add", linked, "-b", "feature")
	borrower := filepath.Join(repos, "borrower")
	git(t, home, root, "clone", "--shared", main, borrower)
	container := newRepo(t, home, filepath.Join(repos, "container"))
	inner := mustMkdir(t, filepath.Join(container, "inner"))
	alias := filepath.Join(root, "alias")
	if err := os.Symlink(container, alias); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct{ checkout, listed string }{
		"gitdir pointer":        {linked, main},
		"borrowed objects":      {borrower, filepath.Join(main, ".git", "objects")},
		"symlinked parent":      {container, filepath.Join(alias, "inner")},
		"objects of its own":    {container, filepath.Join(container, ".git", "objects")},
		"directory in checkout": {container, inner},
	} {
		if entry := entryFor(t, run(t, gitOptions(repos)), c.checkout); entry.Git == nil || entry.Git.Degraded {
			t.Fatalf("%s: control state = %+v", name, entry.Git)
		}
		opts := gitOptions(repos)
		opts.WorktreePolicy = neverEnterPolicy(c.listed)
		entry := entryFor(t, run(t, opts), c.checkout)
		if entry.Git == nil || !strings.Contains(entry.Git.DegradedReason, "Git was not asked") {
			t.Errorf("%s: Git was asked: %+v", name, entry.Git)
		}
	}
}

// Layouts in which Git leaves the checkout by another way than its own
// history. The control run proves that Git reads each one normally.
func TestNeverEnterKeepsGitOutOfIndirectLayouts(t *testing.T) {
	requireGit(t)
	home := t.TempDir()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	outside := mustMkdir(t, filepath.Join(root, "outside"))
	repos := mustMkdir(t, filepath.Join(root, "repos"))
	newIn := func(name string) string { return newRepo(t, home, filepath.Join(repos, name)) }

	redirected := newIn("redirected")
	elsewhere := mustMkdir(t, filepath.Join(outside, "elsewhere"))
	git(t, home, redirected, "config", "core.worktree", elsewhere)

	included := newIn("included")
	mustWrite(t, filepath.Join(outside, "conf", "extra"), "[user]\n\tname = fixture\n")
	git(t, home, included, "config", "include.path", filepath.Join(outside, "conf", "extra"))

	owner := newIn("owner")
	git(t, home, owner, "worktree", "add", filepath.Join(outside, "linked"), "-b", "feature")

	library := newRepo(t, home, filepath.Join(outside, "library"))
	super := newIn("super")
	git(t, home, super, "-c", "protocol.file.allow=always", "submodule", "add", "--reference", library, library, "lib")
	git(t, home, super, "commit", "-m", "submodule")

	inner := mustMkdir(t, filepath.Join(newIn("container"), "inner"))

	for name, c := range map[string]struct{ root, checkout, listed string }{
		"core.worktree":               {repos, redirected, elsewhere},
		"included configuration":      {repos, included, filepath.Join(outside, "conf")},
		"another worktree":            {repos, owner, filepath.Join(outside, "linked")},
		"submodule borrows objects":   {repos, super, filepath.Join(library, ".git", "objects")},
		"root spelled through a link": {repos, "", inner},
	} {
		if name == "root spelled through a link" {
			// The root itself may not be a symlink; its parent may.
			c.root = filepath.Join(mustSymlink(t, root, filepath.Join(t.TempDir(), "up")), "repos")
			c.checkout = filepath.Join(c.root, "container")
		}
		if entry := entryFor(t, run(t, gitOptions(c.root)), c.checkout); entry.Git == nil {
			t.Fatalf("%s: control: no Git state", name)
		} else if strings.Contains(entry.Git.DegradedReason, "Git was not asked") {
			t.Fatalf("%s: control: Git was not asked", name)
		}
		opts := gitOptions(c.root)
		opts.WorktreePolicy = neverEnterPolicy(c.listed)
		entry := entryFor(t, run(t, opts), c.checkout)
		if entry.Git == nil || !strings.Contains(entry.Git.DegradedReason, "Git was not asked") {
			t.Errorf("%s: Git was asked: %+v", name, entry.Git)
		}
	}
}

// Each source lies in the held directory and names a path outside it. The
// control finds all of them, so a reference in the held run proves a read.
func TestNeverEnterClosesServiceSources(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	held, open := filepath.Join(root, "held"), mustMkdir(t, filepath.Join(root, "open"))
	app := func(name string) string { return filepath.Join(root, "apps", name) }
	mustWrite(t, filepath.Join(held, "units", "a.service"), "[Service]\nExecStart="+app("systemd")+"\n")
	mustWrite(t, filepath.Join(held, "linked", "b.service"), "[Service]\nExecStart="+app("linked")+"\n")
	mustSymlink(t, filepath.Join(held, "linked", "b.service"), filepath.Join(open, "b.service"))
	mustWrite(t, filepath.Join(held, "cron", "job"), "* * * * * root "+app("cron")+"\n")
	mustWrite(t, filepath.Join(held, "dump.pm2"), `[{"name":"w","pm2_env":{"pm_cwd":"`+app("pm2")+`"}}]`)
	mustWrite(t, filepath.Join(held, "conf.yaml"), "path: "+app("config")+"\n")
	mustWrite(t, filepath.Join(held, "pipelines", "p.yaml"), "steps:\n  - command: "+app("stagehand")+"\n")
	// A second file shows whether the directory was listed: its files would
	// then be recorded one by one.
	mustWrite(t, filepath.Join(held, "cron", "other"), "")
	mustWrite(t, filepath.Join(held, "pipelines", "q.yaml"), "steps: []\n")
	names := []string{"systemd", "linked", "cron", "pm2", "config", "stagehand"}

	found := func(policy *config.Policy) (map[string]bool, core.CollectorReport) {
		opts := fixtureOptions(mustMkdir(t, filepath.Join(root, "apps")))
		opts.Services, opts.WorktreePolicy = true, policy
		opts.ServiceSources = ServiceSources{SystemdDirs: []string{filepath.Join(held, "units"), open},
			CronPaths: []string{filepath.Join(held, "cron")}, PM2Dumps: []string{filepath.Join(held, "dump.pm2")},
			ConfigFiles: []string{filepath.Join(held, "conf.yaml")}, StagehandDirs: []string{filepath.Join(held, "pipelines")}}
		result := run(t, opts)
		seen := map[string]bool{}
		for _, ref := range result.References {
			seen[ref.Path] = true
		}
		return seen, reportFor(t, result, CollectorServices)
	}
	control, _ := found(neverEnterPolicy())
	closed, report := found(neverEnterPolicy(held))
	for _, name := range names {
		if !control[app(name)] {
			t.Errorf("control: the %s source gave no reference", name)
		}
		if closed[app(name)] {
			t.Errorf("the %s source in the held directory was read", name)
		}
	}
	if report.Status != core.CollectorPartial || report.Unknowns != len(names) {
		t.Errorf("report = %+v, want %d sources recorded as unread", report, len(names))
	}
}

// A symlink inside a held directory is the witness: only resolving it there
// can produce a reference to its target.
func TestNeverEnterStopsReferenceResolution(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	held, target := mustMkdir(t, filepath.Join(root, "held")), mustMkdir(t, filepath.Join(root, "target"))
	link := mustSymlink(t, target, filepath.Join(held, "link"))
	for _, c := range []struct {
		guard noentry.Guard
		want  bool
	}{{noentry.Guard{}, true}, {noentry.New([]string{held}), false}} {
		refs, _, err := specPathReferences("command: "+link+"\n", "s", "d", nil, nil, c.guard)
		if err != nil {
			t.Fatal(err)
		}
		var spelled, resolved bool
		for _, ref := range refs {
			spelled, resolved = spelled || ref.Path == link, resolved || ref.Path == target
		}
		if !spelled || resolved != c.want {
			t.Errorf("spelled %t, resolved %t, want resolved %t", spelled, resolved, c.want)
		}
	}
	mustWrite(t, filepath.Join(held, "a,"), "")
	if _, err := composePaths(filepath.Join(held, "a")+",/b", noentry.New([]string{held})); err == nil || !strings.Contains(err.Error(), noentry.Reason) {
		t.Errorf("compose paths = %v, want a refusal to look inside", err)
	}
}

// Layouts of the third review: each control run proves Git reads it normally.
func TestNeverEnterKeepsGitOutOfSubmodulesAndSpellings(t *testing.T) {
	requireGit(t)
	home := t.TempDir()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	outside, repos := mustMkdir(t, filepath.Join(root, "outside")), mustMkdir(t, filepath.Join(root, "repos"))
	newIn := func(name string) string { return newRepo(t, home, filepath.Join(repos, name)) }
	allow := []string{"-c", "protocol.file.allow=always"}
	library := newRepo(t, home, filepath.Join(outside, "library"))
	source := newRepo(t, home, filepath.Join(outside, "source"))
	git(t, home, library, "worktree", "add", filepath.Join(root, "spare"), "-b", "spare")

	super := newIn("super")
	git(t, home, super, append(allow, "submodule", "add", source, "lib")...)
	git(t, home, super, "commit", "-m", "submodule")
	linked := filepath.Join(repos, "linked")
	git(t, home, super, "worktree", "add", linked, "-b", "linked")
	git(t, home, linked, append(allow, "submodule", "update", "--init", "--reference", library, "lib")...)

	// Relative values in a submodule's configuration start at its working tree.
	ignored := mustMkdir(t, filepath.Join(outside, "ignored"))
	mustWrite(t, filepath.Join(ignored, "ignore"), "x\n")
	git(t, home, filepath.Join(linked, "lib"), "config", "core.excludesFile", "../../../outside/ignored/ignore")

	// The walk reaches this submodule's Git directory first without a checkout.
	wrapped := mustMkdir(t, filepath.Join(outside, "wrapped"))
	mustWrite(t, filepath.Join(wrapped, "attributes"), "x -text\n")
	wrapper := filepath.Join(root, "wrapper")
	mustWrite(t, wrapper, "[core]\n\tattributesFile = ../../../outside/wrapped/attributes\n")
	git(t, home, filepath.Join(linked, "lib"), "config", "include.path", wrapper)

	// Git changes to core.worktree, here the parent of the checkout, and reads
	// relative values from there. It is absolute, so that it does not lead to
	// the listed directory itself when read against the checkout.
	lower := newIn("lower")
	above := mustMkdir(t, filepath.Join(outside, "above"))
	mustWrite(t, filepath.Join(above, "ignore"), "x\n")
	git(t, home, lower, "config", "core.excludesFile", "../outside/above/ignore")
	git(t, home, lower, "config", "core.worktree", repos)

	// Janitor asks Git about a submodule's store even when it has no checkout.
	stored := newIn("stored")
	names := mustMkdir(t, filepath.Join(outside, "names"))
	mustWrite(t, filepath.Join(names, "mailmap"), "")
	git(t, home, stored, append(allow, "submodule", "add", source, "lib")...)
	git(t, home, stored, "commit", "-m", "submodule")
	// Git reads the mailmap only for a commit it can name: HEAD is also a file
	// in the store, a packed stash is not.
	mustWrite(t, filepath.Join(stored, "lib", "stashed"), "x\n")
	git(t, home, filepath.Join(stored, "lib"), "add", "stashed")
	git(t, home, filepath.Join(stored, "lib"), "stash")
	git(t, home, filepath.Join(stored, "lib"), "pack-refs", "--all")
	git(t, home, stored, "submodule", "deinit", "-f", "lib")
	store := filepath.Join(stored, ".git", "modules", "lib", "config")
	git(t, home, stored, "config", "-f", store, "core.worktree", stored)
	git(t, home, stored, "config", "-f", store, "mailmap.file", "../../outside/names/mailmap")

	depths := newIn("depths")
	deeper := mustMkdir(t, filepath.Join(outside, "deeper"))
	mustWrite(t, filepath.Join(deeper, "ignore"), "x\n")
	extra := filepath.Join(root, "extra")
	mustWrite(t, extra, "[core]\n\texcludesFile = ../../../../outside/deeper/ignore\n")
	for _, name := range []string{"a", "deep/b"} {
		git(t, home, depths, append(allow, "submodule", "add", source, name)...)
		git(t, home, filepath.Join(depths, name), "config", "include.path", extra)
	}
	git(t, home, depths, "commit", "-m", "submodules")

	embedded := newIn("embedded")
	git(t, home, embedded, "clone", "--shared", library, "lib")
	git(t, home, embedded, "add", "lib")
	git(t, home, embedded, "commit", "-m", "embedded")

	pointed := newIn("pointed")
	git(t, home, library, "worktree", "add", filepath.Join(pointed, "lib"), "-b", "pointed")
	git(t, home, pointed, "add", "lib")
	git(t, home, pointed, "commit", "-m", "pointed")

	included := newIn("included")
	conf := mustMkdir(t, filepath.Join(outside, "conf"))
	mustWrite(t, filepath.Join(conf, "ignore"), "x\n")
	mustWrite(t, filepath.Join(included, ".git", "extra"), "[core]\n\texcludesFile = "+filepath.Join(conf, "ignore")+"\n")
	git(t, home, included, "config", "include.path", "extra")

	moved := mustMkdir(t, filepath.Join(outside, "moved"))
	comment := func(name, mark string) string {
		repo := newIn(name)
		config := filepath.Join(repo, ".git", "config")
		data, err := os.ReadFile(config)
		if err != nil {
			t.Fatal(err)
		}
		mustWrite(t, config, string(data)+"[core]\n\tworktree = "+moved+" "+mark+" moved\n")
		return repo
	}

	for name, c := range map[string]struct{ checkout, listed string }{
		"submodule of a linked worktree":     {linked, filepath.Join(library, ".git", "objects")},
		"value relative to a submodule":      {linked, ignored},
		"include shared by submodules":       {depths, deeper},
		"include of a linked submodule":      {linked, wrapped},
		"submodule store without a checkout": {stored, names},
		"value relative to core.worktree":    {lower, above},
		"embedded submodule":                 {embedded, filepath.Join(library, ".git", "objects")},
		"submodule that is a worktree":       {pointed, library},
		"include without a slash":            {included, conf},
		"comment after a semicolon":          {comment("semicolon", ";"), moved},
		"comment after a hash":               {comment("hash", "#"), moved},
	} {
		if entry := entryFor(t, run(t, gitOptions(repos)), c.checkout); entry.Git == nil || strings.Contains(entry.Git.DegradedReason, "Git was not asked") {
			t.Fatalf("%s: control: %+v", name, entry.Git)
		}
		opts := gitOptions(repos)
		opts.WorktreePolicy = neverEnterPolicy(c.listed)
		if entry := entryFor(t, run(t, opts), c.checkout); entry.Git == nil || !strings.Contains(entry.Git.DegradedReason, "Git was not asked") {
			t.Errorf("%s: Git was asked: %+v", name, entry.Git)
		}
	}
}

// Git reads .config/git/ignore below its home; the checkout must not be it.
func TestGitDoesNotUseCheckoutAsHome(t *testing.T) {
	requireGit(t)
	home, root := t.TempDir(), t.TempDir()
	repo := newRepo(t, home, filepath.Join(root, "app"))
	mustWrite(t, filepath.Join(repo, ".git", "info", "exclude"), ".config\n")
	mustWrite(t, filepath.Join(repo, ".config", "git", "ignore"), "dirty.txt\n")
	mustWrite(t, filepath.Join(repo, "dirty.txt"), "")
	if entry := entryFor(t, run(t, gitOptions(root)), repo); entry.Git == nil || entry.Git.DirtyFiles != 1 {
		t.Fatalf("Git = %+v, want dirty.txt untracked", entry.Git)
	}
}

// An empty .git is no repository; Git must not go on to the enclosing one,
// whose status lists the held directory.
func TestGitDoesNotClimbFromEmptyGitDirectory(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("core.GitCeilingEnv needs /proc")
	}
	requireGit(t)
	workspace := newRepo(t, t.TempDir(), filepath.Join(t.TempDir(), "workspace"))
	held := mustMkdir(t, filepath.Join(workspace, "held"))
	mustWrite(t, filepath.Join(held, "evidence.txt"), "")
	tool := mustMkdir(t, filepath.Join(workspace, "tool"))
	mustMkdir(t, filepath.Join(tool, ".git"))
	opts := gitOptions(workspace)
	opts.WorktreePolicy = neverEnterPolicy(held)
	if entry := entryFor(t, run(t, opts), tool); entry.Git == nil || !entry.Git.Degraded || !strings.Contains(entry.Git.DegradedReason, "not a git repository") {
		t.Fatalf("Git = %+v, want no repository", entry.Git)
	}
}
