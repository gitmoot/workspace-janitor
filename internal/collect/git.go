package collect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/gitmoot/workspace-janitor/internal/core"
)

// maxGitFileBytes bounds how much of a ".git" pointer file is read. A real
// gitfile is one short line.
const maxGitFileBytes = 4096

// gitReadOnlyVerbs is the complete set of Git subcommands this collector may
// run. Every one is local and read-only.
//
// The allowlist exists to make the "never fetch during a scan" rule
// enforceable rather than aspirational: adding a network verb requires
// editing this list, and runGit refuses anything absent from it.
var gitReadOnlyVerbs = map[string]struct{}{
	"rev-parse":    {},
	"rev-list":     {},
	"status":       {},
	"stash":        {},
	"config":       {},
	"worktree":     {},
	"ls-files":     {},
	"ls-tree":      {},
	"for-each-ref": {},
	"log":          {},
}

// errGitVerbNotAllowed reports an attempt to run a non-allowlisted command.
var errGitVerbNotAllowed = errors.New("collect: git subcommand is not in the read-only allowlist")

// gitRunner executes bounded, read-only git commands.
type gitRunner struct {
	binary  string
	timeout time.Duration
}

func newGitRunner(opts *Options) gitRunner {
	binary := opts.GitBinary
	if binary == "" {
		binary = "git"
	}
	return gitRunner{binary: binary, timeout: opts.Limits.GitTimeout}
}

// run executes one git command in dir under the configured timeout.
func (g gitRunner) run(ctx context.Context, dir string, args ...string) (string, error) {
	return g.runOutput(ctx, dir, 0, args...)
}

func (g gitRunner) runOutput(ctx context.Context, dir string, limit int, args ...string) (string, error) {
	if len(args) == 0 {
		return "", errGitVerbNotAllowed
	}
	if _, ok := gitReadOnlyVerbs[args[0]]; !ok {
		return "", fmt.Errorf("%w: %q", errGitVerbNotAllowed, args[0])
	}
	ctx, cancel := context.WithTimeout(ctx, g.timeout)
	defer cancel()

	// Replace refs, grafts and the commit-graph must not redirect object or
	// parent lookups; status must never run an fsmonitor hook.
	isolation := core.GitIsolationArgs()
	commandArgs := make([]string, 0, len(isolation)+len(args))
	commandArgs = append(commandArgs, isolation...)
	commandArgs = append(commandArgs, args...)
	cmd := exec.CommandContext(ctx, g.binary, commandArgs...)
	cmd.Dir = dir
	cmd.Env = append([]string{
		"PATH=" + os.Getenv("PATH"),
		// No home: Git would read .config/git below it.
		"HOME=/nonexistent",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_OPTIONAL_LOCKS=0",
		"GIT_ASKPASS=true",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"LC_ALL=C",
	}, core.GitIsolationEnv()...)
	var stdout, stderr limitedGitOutput
	stdout.limit, stderr.limit = limit, limit
	stdout.cancel, stderr.cancel = cancel, cancel
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	configureProcessGroup(cmd)
	// Backstop for a grandchild that survives the group kill: Wait returns
	// shortly after the deadline instead of blocking on an inherited pipe.
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	if stdout.exceeded || stderr.exceeded {
		return "", errors.New("Git contents proof exceeded its output bound")
	}
	if ctxErr := ctx.Err(); errors.Is(ctxErr, context.DeadlineExceeded) {
		return "", fmt.Errorf("git %s timed out after %s", args[0], g.timeout)
	}
	if err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail == "" {
			detail = err.Error()
		}
		return "", fmt.Errorf("git %s failed: %s", strings.Join(args, " "), detail)
	}
	return strings.TrimRight(stdout.String(), "\n"), nil
}

type limitedGitOutput struct {
	buffer   bytes.Buffer
	limit    int
	exceeded bool
	cancel   context.CancelFunc
}

func (b *limitedGitOutput) Write(p []byte) (int, error) {
	if b.limit > 0 && len(p) > b.limit-b.buffer.Len() {
		b.exceeded = true
		b.cancel()
		return 0, errors.New("Git output bound exceeded")
	}
	return b.buffer.Write(p)
}

func (b *limitedGitOutput) String() string { return b.buffer.String() }

// collectGit enriches directory entries that are Git working trees.
//
// Any command failure or timeout degrades the state and protects the path:
// an unobserved repository must never be presented as clean.
func collectGit(ctx context.Context, opts *Options, entries []core.Entry, now time.Time) core.CollectorReport {
	report := core.CollectorReport{Name: CollectorGit, Status: core.CollectorRan}
	runner := newGitRunner(opts)
	leadsGit := opts.noEntry.GitChecker()

	for i := range entries {
		entry := &entries[i]
		if entry.Kind != core.EntryKindDirectory {
			continue
		}
		if opts.noEntry.Holds(entry.Path, entry.FilesystemID) {
			continue
		}
		// Asked before gitMarker, which stats a gitdir pointer's target.
		held := leadsGit(entry.Path)
		var marker string
		var kind gitMarkerKind
		var err error
		if !held {
			marker, kind, err = gitMarker(entry.Path)
		}
		if held || (err != nil || kind != gitMarkerNone) && opts.noEntry.Overlaps(entry.Path) {
			// git status lists untracked directories and cannot be told to
			// stay out of one, and Git reads its history wherever the
			// checkout points. The gap is this entry's alone.
			report.Visited++
			detail := "Git was not asked: it could not be ruled out that Git would open a directory that protect.never_enter keeps every scan out of"
			entry.Git = &core.GitState{RepoRoot: entry.Path, Degraded: true, DegradedReason: detail}
			addUnknown(entry, core.SourceGit, core.ProtectPolicyProtected, "git_not_inspected", detail, now)
			continue
		}
		switch {
		case err != nil:
			report.Visited++
			report.Unknowns++
			report.Status = core.CollectorPartial
			entry.Git = &core.GitState{Degraded: true, DegradedReason: err.Error()}
			addUnknown(entry, core.SourceGit, core.ProtectBrokenGitMetadata,
				"git_marker_unreadable", err.Error(), now)
			continue
		case kind == gitMarkerNone:
			continue
		}
		report.Visited++
		if collectRepository(ctx, runner, entry, marker, kind, now) {
			report.Unknowns++
			report.Status = core.CollectorPartial
		}
		report.Recorded++
		if entry.Git != nil && !entry.Git.Bare && !entry.Git.Degraded && entry.Git.DirtyFiles == 0 {
			if published, err := proveWorktreeContents(ctx, runner, entry.Path, opts, entry.Git, now); err != nil {
				var refusal *worktreePolicyRefusal
				if errors.As(err, &refusal) {
					entry.Git.ContentsProtection = refusal.Error()
					addProtection(entry, core.Protection{Kind: core.ProtectPolicyProtected, Source: core.SourceGit, Blocking: true, Reason: refusal.Error()})
					addEvidence(entry, core.Evidence{Source: core.SourceGit, Signal: "worktree_protected_name", Detail: refusal.Error(), ObservedAt: now})
				} else {
					entry.Git.Degraded = true
					entry.Git.DegradedReason = err.Error()
					addUnknown(entry, core.SourceGit, core.ProtectCollectorFailure,
						"worktree_contents_unknown", err.Error(), now)
					report.Unknowns++
					report.Status = core.CollectorPartial
				}
			} else {
				entry.Git.ContentsKnown = true
				// protect.published_name_matches: allow resolved these
				// matches; they are reported, never silently waived.
				for _, detail := range published {
					addEvidence(entry, core.Evidence{Source: core.SourceGit, Signal: "worktree_published_name_match", Detail: detail, ObservedAt: now})
				}
			}
		}
	}

	if report.Detail == "" {
		report.Detail = fmt.Sprintf("inspected %d repositor(ies) with a %s timeout, read-only verbs only",
			report.Recorded, opts.Limits.GitTimeout)
	}
	return report
}

type gitMarkerKind int

const (
	gitMarkerNone gitMarkerKind = iota
	gitMarkerDirectory
	gitMarkerFile
)

// gitMarker inspects "<dir>/.git" without following it.
func gitMarker(dir string) (string, gitMarkerKind, error) {
	path := filepath.Join(dir, ".git")
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", gitMarkerNone, nil
		}
		return "", gitMarkerNone, fmt.Errorf("lstat %s: %v", path, err)
	}
	switch {
	case info.IsDir():
		return path, gitMarkerDirectory, nil
	case info.Mode().IsRegular():
		if info.Size() > maxGitFileBytes {
			return "", gitMarkerFile, fmt.Errorf("gitfile %s is %d bytes, larger than the %d byte bound", path, info.Size(), maxGitFileBytes)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return "", gitMarkerFile, fmt.Errorf("read %s: %v", path, err)
		}
		target := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(data)), "gitdir:"))
		if target == "" || target == strings.TrimSpace(string(data)) {
			return "", gitMarkerFile, fmt.Errorf("gitfile %s does not contain a gitdir pointer", path)
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(dir, target)
		}
		if _, err := os.Stat(target); err != nil {
			return "", gitMarkerFile, fmt.Errorf("gitfile %s points at %s which is unreadable: %v", path, target, err)
		}
		return filepath.Clean(target), gitMarkerFile, nil
	default:
		return "", gitMarkerFile, fmt.Errorf("%s is neither a directory nor a gitfile", path)
	}
}

// collectRepository fills entry.Git. It returns true when anything was left
// unknown.
func collectRepository(ctx context.Context, runner gitRunner, entry *core.Entry, marker string, kind gitMarkerKind, now time.Time) bool {
	state := &core.GitState{RepoRoot: entry.Path}
	entry.Git = state
	if kind == gitMarkerFile {
		state.WorktreeOf = worktreeParent(marker)
		addEvidence(entry, core.Evidence{
			Source:     core.SourceGit,
			Signal:     "linked_worktree",
			Detail:     "git directory " + marker,
			ObservedAt: now,
		})
	}

	degrade := func(reason string, kind core.ProtectionKind, signal string) bool {
		state.Degraded = true
		state.DegradedReason = reason
		addUnknown(entry, core.SourceGit, kind, signal, reason, now)
		return true
	}

	state.LastActivity = lastActivity(entry.ModifiedAt, marker)

	commonDir, err := runner.run(ctx, entry.Path, "rev-parse", "--git-common-dir")
	if err != nil {
		return degrade(err.Error(), degradeKind(err), "git_rev_parse_failed")
	}
	if !filepath.IsAbs(commonDir) {
		commonDir = filepath.Join(entry.Path, commonDir)
	}
	commonDir = filepath.Clean(commonDir)

	if bare, err := runner.run(ctx, entry.Path, "rev-parse", "--is-bare-repository"); err != nil {
		return degrade(err.Error(), degradeKind(err), "git_rev_parse_failed")
	} else {
		state.Bare = bare == "true"
	}

	if remote, err := runner.run(ctx, entry.Path, "config", "--get", "remote.origin.url"); err == nil {
		state.Remote = remote
	}

	status, err := runner.run(ctx, entry.Path, "status", "--porcelain=v2", "--branch", "--untracked-files=all", "--no-renames")
	if err != nil {
		return degrade(err.Error(), degradeKind(err), "git_status_failed")
	}
	parseStatus(status, state)

	// Stashes live in the shared repository, like branches: removing a
	// linked worktree leaves them intact, so only a primary checkout
	// counts them as work it would take with it.
	if kind != gitMarkerFile {
		if stashes, err := runner.run(ctx, entry.Path, "stash", "list"); err != nil {
			return degrade(err.Error(), degradeKind(err), "git_stash_failed")
		} else {
			state.Stashes = countLines(stashes)
		}
	}

	if !state.Bare {
		unpublished, err := unpublishedCommits(ctx, runner, entry.Path, marker, state.Head != "", kind == gitMarkerFile)
		if err != nil {
			return degrade(err.Error(), degradeKind(err), "git_publication_unknown")
		}
		state.UnpublishedCommits, state.PublicationKnown = unpublished, true
	}
	if kind != gitMarkerFile {
		budget := 256
		if err := collectSubmoduleWork(ctx, runner, filepath.Join(commonDir, "modules"), state, &budget); err != nil {
			return degrade(err.Error(), degradeKind(err), "git_submodule_publication_unknown")
		}
	}

	state.Locked = gitLocked(commonDir, marker, kind)
	if state.Locked {
		addProtection(entry, core.Protection{
			Kind:     core.ProtectLockHeld,
			Reason:   "a Git lock file is present",
			Source:   core.SourceGit,
			Blocking: true,
		})
	}

	addEvidence(entry, core.Evidence{
		Source: core.SourceGit,
		Signal: "git_state",
		Detail: fmt.Sprintf("branch %q head %q dirty %d stashes %d unpublished %d upstream %t",
			state.Branch, shortHead(state.Head), state.DirtyFiles, state.Stashes, state.UnpublishedCommits, state.UpstreamKnown),
		ObservedAt: now,
	})

	if state.DirtyFiles > 0 {
		addProtection(entry, core.Protection{
			Kind:     core.ProtectDirtyRepository,
			Reason:   fmt.Sprintf("%d uncommitted change(s)", state.DirtyFiles),
			Source:   core.SourceGit,
			Blocking: true,
		})
	}
	if state.Stashes > 0 {
		addProtection(entry, core.Protection{
			Kind:     core.ProtectStashedWork,
			Reason:   fmt.Sprintf("%d stash entr(ies)", state.Stashes),
			Source:   core.SourceGit,
			Blocking: true,
		})
	}
	if state.UnpublishedCommits > 0 {
		addProtection(entry, core.Protection{
			Kind:     core.ProtectUnpublishedCommits,
			Reason:   fmt.Sprintf("%d commit(s) are not on any remote-tracking branch", state.UnpublishedCommits),
			Source:   core.SourceGit,
			Blocking: true,
		})
	}
	return false
}

// lastActivity is the newest of the checkout's own modification time and
// its Git directory's HEAD, index, and HEAD reflog. A missing file (no
// commit yet, no reflog) is skipped rather than treated as unknown.
func lastActivity(checkout time.Time, gitDir string) time.Time {
	newest := checkout
	for _, name := range []string{"HEAD", "index", filepath.Join("logs", "HEAD")} {
		if info, err := os.Lstat(filepath.Join(gitDir, name)); err == nil && info.ModTime().After(newest) {
			newest = info.ModTime()
		}
	}
	return newest.UTC()
}

// unpublishedCommits counts commits that removing this checkout would lose:
// those not contained in any remote-tracking branch. It reads only local
// refs; a scan never fetches, so "published" means "was on a remote as of
// the last fetch". A repository without remotes counts all of its history.
//
// A linked worktree's branches live in the shared repository, which
// survives the worktree, so only its HEAD is at risk. A primary repository
// takes every local branch with it.
func unpublishedCommits(ctx context.Context, runner gitRunner, dir, gitDir string, hasHead, linked bool) (int, error) {
	args := []string{"rev-list", "--count"}
	if hasHead {
		args = append(args, "HEAD")
	}
	if !linked {
		args = append(args, "--all")
	}
	// Pseudorefs are not included by --all. They can be the only remaining
	// reference to interrupted work or a commit saved by reset.
	for _, ref := range []string{"ORIG_HEAD", "MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "REBASE_HEAD"} {
		if _, err := os.Lstat(filepath.Join(gitDir, ref)); err == nil {
			args = append(args, ref)
		} else if !errors.Is(err, os.ErrNotExist) {
			return 0, err
		}
	}
	if len(args) == 2 {
		// An unborn linked worktree has nothing of its own to lose.
		return 0, nil
	}
	out, err := runner.run(ctx, dir, append(args, "--not", "--remotes")...)
	if err != nil {
		return 0, err
	}
	count, err := strconv.Atoi(strings.TrimSpace(out))
	if err != nil || count < 0 {
		return 0, fmt.Errorf("git rev-list returned %q, not a commit count", out)
	}
	return count, nil
}

// Submodule object stores belong to the primary repository, including stores
// for deinitialized submodules. Inspect only metadata namespaces, never objects.
func collectSubmoduleWork(ctx context.Context, runner gitRunner, path string, state *core.GitState, budget *int) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("submodule metadata is not a real directory: %s", path)
	}
	names, err := readDirNamesBounded(path, *budget+1)
	if err != nil {
		return err
	}
	for _, name := range names.names {
		*budget--
		if *budget < 0 {
			return fmt.Errorf("submodule metadata exceeds inspection budget")
		}
		child := filepath.Join(path, name)
		info, err := os.Lstat(child)
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("unexpected submodule metadata: %s", child)
		}
		if _, err := os.Lstat(filepath.Join(child, "HEAD")); errors.Is(err, os.ErrNotExist) {
			if err := collectSubmoduleWork(ctx, runner, child, state, budget); err != nil {
				return err
			}
			continue
		} else if err != nil {
			return err
		}
		stashRef, err := runner.run(ctx, child, "for-each-ref", "--format=%(objectname)", "refs/stash")
		if err != nil {
			return err
		}
		if strings.TrimSpace(string(stashRef)) != "" {
			stashes, err := runner.run(ctx, child, "log", "-g", "--format=%H", "refs/stash")
			if err != nil {
				return err
			}
			state.Stashes += countLines(stashes)
		}
		unpublished, err := unpublishedCommits(ctx, runner, child, child, true, false)
		if err != nil {
			return err
		}
		state.UnpublishedCommits += unpublished
		if err := collectSubmoduleWork(ctx, runner, filepath.Join(child, "modules"), state, budget); err != nil {
			return err
		}
	}
	return nil
}

// degradeKind maps a Git failure onto the protection that describes it.
func degradeKind(err error) core.ProtectionKind {
	if strings.Contains(err.Error(), "timed out") {
		return core.ProtectCollectorFailure
	}
	return core.ProtectBrokenGitMetadata
}

// parseStatus reads `git status --porcelain=v2 --branch` output.
func parseStatus(output string, state *core.GitState) {
	for _, line := range strings.Split(output, "\n") {
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, "# ") {
			// Any non-header porcelain line is a change: tracked
			// modification (1/2), unmerged (u), untracked (?), or ignored
			// (!), and ignored entries are not requested.
			state.DirtyFiles++
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		switch fields[1] {
		case "branch.oid":
			if fields[2] != "(initial)" {
				state.Head = fields[2]
			}
		case "branch.head":
			if fields[2] != "(detached)" {
				state.Branch = fields[2]
			}
		case "branch.upstream":
			state.UpstreamKnown = true
		}
	}
}

// gitLocked reports whether a lock file is present in the repository or in
// the linked worktree's administrative directory.
func gitLocked(commonDir, marker string, kind gitMarkerKind) bool {
	candidates := []string{filepath.Join(commonDir, "index.lock")}
	if kind == gitMarkerFile {
		candidates = append(candidates,
			filepath.Join(marker, "index.lock"),
			filepath.Join(marker, "locked"),
		)
	}
	for _, candidate := range candidates {
		if _, err := os.Lstat(candidate); err == nil {
			return true
		}
	}
	return false
}

// worktreeParent maps ".../<repo>/.git/worktrees/<name>" to the repository
// working tree that owns the linked worktree.
func worktreeParent(gitDir string) string {
	parent := filepath.Dir(gitDir)
	if filepath.Base(parent) != "worktrees" {
		return ""
	}
	common := filepath.Dir(parent)
	if filepath.Base(common) == ".git" {
		return filepath.Dir(common)
	}
	return common
}

func countLines(output string) int {
	output = strings.TrimSpace(output)
	if output == "" {
		return 0
	}
	return len(strings.Split(output, "\n"))
}

func shortHead(head string) string {
	if len(head) > 12 {
		return head[:12]
	}
	return head
}
