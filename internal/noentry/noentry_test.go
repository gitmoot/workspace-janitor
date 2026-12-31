package noentry

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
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

func TestNewHoldsRealPathOfDirectoryCreatedLater(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "real"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real", filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	guard := New([]string{filepath.Join(root, "alias", "held")})
	held := filepath.Join(root, "real", "held")
	if err := os.Mkdir(held, 0o700); err != nil {
		t.Fatal(err)
	}
	if !guard.Leads(held) || !guard.Overlaps(filepath.Dir(held)) {
		t.Error("a directory created after the guard is open at its real path")
	}
}

// Git writes each index itself, so the reader is held to the real format.
func TestGitlinksReadsEveryIndexVersion(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	for _, format := range []string{"sha1", "sha256"} {
		for _, version := range []string{"2", "3", "4"} {
			dir := t.TempDir()
			git := func(args ...string) {
				t.Helper()
				cmd := exec.Command("git", args...)
				cmd.Dir, cmd.Env = dir, []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "GIT_CONFIG_NOSYSTEM=1"}
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("git %v: %v\n%s", args, err, out)
				}
			}
			git("init", "-q", "--object-format="+format)
			id := strings.Repeat("1", map[string]int{"sha1": 40, "sha256": 64}[format])
			// Long enough for a two-byte prefix length in version 4.
			git("update-index", "--add", "--cacheinfo", "100644,"+id+",a/"+strings.Repeat("long", 60))
			git("update-index", "--add", "--cacheinfo", "160000,"+id+",b/sub")
			git("update-index", "--add", "--cacheinfo", "160000,"+id+",z")
			if version == "3" {
				if err := os.WriteFile(filepath.Join(dir, "later"), nil, 0o600); err != nil {
					t.Fatal(err)
				}
				git("add", "-N", "later") // needs extended flags
			} else {
				git("update-index", "--index-version", version)
			}
			data, err := os.ReadFile(filepath.Join(dir, ".git", "index"))
			if err != nil || data[7] != version[0]-'0' {
				t.Fatalf("index version %d, want %s (%v)", data[7], version, err)
			}
			w := newGitWalk(Guard{})
			names, ok := w.gitlinks(filepath.Join(dir, ".git", "index"), format == "sha256")
			if !ok || !slices.Equal(names, []string{"b/sub", "z"}) {
				t.Errorf("%s version %s: %v, %t", format, version, names, ok)
			}
			if _, ok := parseGitlinks(data[:len(data)/2], 20); ok {
				t.Errorf("%s version %s: a cut-off index was accepted", format, version)
			}
			if version == "2" {
				git("update-index", "--split-index")
				if _, ok := w.gitlinks(filepath.Join(dir, ".git", "index"), format == "sha256"); ok {
					t.Errorf("%s: a split index was accepted", format)
				}
			}
		}
	}
}

// Metadata that reaches the held directory by one way only. Each layout is
// asked about twice, so a refusal for another reason fails the control.
func TestLeadsGitFollowsMetadata(t *testing.T) {
	for name, build := range map[string]func(t *testing.T, repo, held string) (checkout string){
		"link in the Git directory": func(t *testing.T, repo, held string) string {
			link(t, filepath.Join(held, "packed-refs"), filepath.Join(repo, ".git", "packed-refs"))
			return repo
		},
		"link below refs": func(t *testing.T, repo, held string) string {
			link(t, filepath.Join(held, "main"), filepath.Join(repo, ".git", "refs", "heads", "main"))
			return repo
		},
		"linked .gitmodules": func(t *testing.T, repo, held string) string {
			link(t, filepath.Join(held, "modules"), filepath.Join(repo, ".gitmodules"))
			return repo
		},
		"linked loose object": func(t *testing.T, repo, held string) string {
			write(t, filepath.Join(repo, ".git", "objects", "ab", "other"), "")
			link(t, filepath.Join(held, "object"), filepath.Join(repo, ".git", "objects", "ab", "cdef"))
			return repo
		},
		"link behind a linked refs directory": func(t *testing.T, repo, held string) string {
			open := filepath.Join(filepath.Dir(repo), "open")
			write(t, filepath.Join(open, "tags", "v1"), "")
			link(t, held, filepath.Join(open, "heads"))
			if err := os.RemoveAll(filepath.Join(repo, ".git", "refs")); err != nil {
				t.Fatal(err)
			}
			link(t, open, filepath.Join(repo, ".git", "refs"))
			return repo
		},
		// Behind the link, ".." is the parent of the directory linked to.
		"relative alternate of a linked store": func(t *testing.T, repo, held string) string {
			open := filepath.Join(filepath.Dir(repo), "open")
			write(t, filepath.Join(open, "deep", "objects", "info", "alternates"), "../../lib/objects\n")
			write(t, filepath.Join(open, "lib", "objects", "info", "alternates"), filepath.Join(held, "objects")+"\n")
			if err := os.RemoveAll(filepath.Join(repo, ".git", "objects")); err != nil {
				t.Fatal(err)
			}
			link(t, filepath.Join(open, "deep", "objects"), filepath.Join(repo, ".git", "objects"))
			return repo
		},
		// No index names the submodule: only the store itself shows it.
		"submodule store of a linked worktree": func(t *testing.T, repo, held string) string {
			linked := filepath.Join(filepath.Dir(repo), "linked")
			dir := filepath.Join(repo, ".git", "worktrees", "linked")
			write(t, filepath.Join(linked, ".git"), "gitdir: "+dir+"\n")
			write(t, filepath.Join(dir, "commondir"), "../..\n")
			write(t, filepath.Join(dir, "gitdir"), filepath.Join(linked, ".git")+"\n")
			write(t, filepath.Join(dir, "modules", "lib", "HEAD"), "ref: refs/heads/main\n")
			write(t, filepath.Join(dir, "modules", "lib", "objects", "info", "alternates"), filepath.Join(held, "objects")+"\n")
			return linked
		},
	} {
		t.Run(name, func(t *testing.T) {
			root, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			repo, held, other := filepath.Join(root, "repo"), filepath.Join(root, "held"), filepath.Join(root, "other")
			for _, dir := range []string{held, other, filepath.Join(repo, ".git", "refs", "heads"), filepath.Join(repo, ".git", "objects")} {
				if err := os.MkdirAll(dir, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			write(t, filepath.Join(repo, ".git", "HEAD"), "ref: refs/heads/main\n")
			checkout := build(t, repo, held)
			if New([]string{other}).LeadsGit(checkout) {
				t.Fatal("control: refused although nothing leads into the listed directory")
			}
			// Asked twice: the second answer comes from what the scan shares.
			leads := New([]string{held}).GitChecker()
			if !leads(checkout) || !leads(checkout) {
				t.Error("the way into the held directory was not seen")
			}
		})
	}
}

// A configuration read again for each checkout it names adds none twice:
// otherwise every reading multiplies the checkouts still to visit.
func TestGitWalkRecordsEachWorktreeOnce(t *testing.T) {
	repo := filepath.Join(t.TempDir(), "repo")
	if out, err := exec.Command("git", "init", "-q", repo).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, out)
	}
	gitDir := filepath.Join(repo, ".git")
	config := filepath.Join(gitDir, "config")
	write(t, config, "[core]\n\tworktree = /x/a\n\tworktree = /x/b\n\tworktree = /x/a\n")
	w := newGitWalk(New([]string{"/x/held"}))
	for range 2 {
		w.config(config, gitConfig{gitDir: gitDir})
	}
	if got := w.trees[gitDir]; !slices.Equal(got, []string{"/x/a", "/x/b"}) {
		t.Fatalf("recorded worktrees %q", got)
	}
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func link(t *testing.T, target, path string) {
	t.Helper()
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
}

// The alternate spells the held directory but leads elsewhere, because ".."
// follows a link. Only a walk that enters the held one finds the link in it.
func TestLeadsGitWalksOnlyResolvedPaths(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	repo, held := filepath.Join(root, "repo"), filepath.Join(root, "held")
	write(t, filepath.Join(root, "open", "deep", "er", "file"), "")
	write(t, filepath.Join(root, "open", "deep", "held", "objects", "ab", "file"), "")
	link(t, filepath.Join(root, "open", "deep", "er"), filepath.Join(root, "hop"))
	write(t, filepath.Join(held, "objects", "ab", "file"), "")
	link(t, held, filepath.Join(held, "objects", "ab", "back"))
	write(t, filepath.Join(repo, ".git", "HEAD"), "ref: refs/heads/main\n")
	write(t, filepath.Join(repo, ".git", "objects", "info", "alternates"), root+"/hop/../held/objects\n")
	if New([]string{held}).LeadsGit(repo) {
		t.Error("the check entered the held directory")
	}
}
