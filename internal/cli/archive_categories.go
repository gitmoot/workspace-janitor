package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/gitmoot/workspace-janitor/internal/collect"
	"github.com/gitmoot/workspace-janitor/internal/config"
	"github.com/gitmoot/workspace-janitor/internal/core"
	"github.com/gitmoot/workspace-janitor/internal/noentry"
	"github.com/gitmoot/workspace-janitor/internal/output"
	"github.com/gitmoot/workspace-janitor/internal/plan"
	"github.com/gitmoot/workspace-janitor/internal/safety"
	"github.com/gitmoot/workspace-janitor/internal/store"
	"github.com/gitmoot/workspace-janitor/internal/workspacearchive"
)

// Category item outcomes.
const (
	categoryRefused         = "refused"
	categoryAlreadyArchived = "already_archived"
	categoryDeferred        = "deferred"
	categoryWouldArchive    = "would_archive"
	categoryArchived        = "archived"
	categoryFailed          = "failed"
)

// categoryArchiveItem is one unit of a category root (a depth-1 entry, or an
// OMP session with its transcript) and what the category run decided about
// it. For omp_session_artifacts it is one session folder's batch: Files and
// SizeBytes count the files in it, and Reasons count the files left out.
type categoryArchiveItem struct {
	Category string `json:"category,omitempty"`
	Kind     string `json:"kind,omitempty"`
	Path     string `json:"path"`
	// Companion is the sibling that belongs to the unit (an OMP session's
	// "<stem>.jsonl"); size and idle cover both.
	Companion        string                    `json:"companion,omitempty"`
	Status           string                    `json:"status"`
	SizeBytes        int64                     `json:"size_bytes"`
	SizeKnown        bool                      `json:"size_known"`
	Files            int                       `json:"files,omitempty"`
	NewestModifiedAt *time.Time                `json:"newest_modified_at,omitempty"`
	IdleFor          string                    `json:"idle_for,omitempty"`
	Reasons          []string                  `json:"reasons,omitempty"`
	Name             string                    `json:"name,omitempty"`
	Binding          *workspacearchive.Binding `json:"binding,omitempty"`
	// CleanupID is the receipt a batch's quarantine will journal its files
	// under: `janitor restore <CleanupID>` restores them.
	CleanupID string `json:"cleanup_id,omitempty"`

	// PublishedNameMatches lists protected-name matches the archive
	// inspection resolved as published tracked files.
	PublishedNameMatches []string `json:"published_name_matches,omitempty"`
	// PublishedSecrets lists built-in secret names found tracked and
	// published in Git (by the Git collector or the archive inspection):
	// leaks to rotate and remove from Git. They keep the item refused.
	PublishedSecrets []core.PublishedSecret `json:"published_secrets,omitempty"`
}

type categoryArchiveReport struct {
	Mode            string                `json:"mode"`
	DryRun          bool                  `json:"dry_run"`
	RunID           string                `json:"run_id"`
	Status          string                `json:"status"`
	Archived        int                   `json:"archived"`
	WouldArchive    int                   `json:"would_archive"`
	AlreadyArchived int                   `json:"already_archived"`
	Refused         int                   `json:"refused"`
	Deferred        int                   `json:"deferred"`
	Failed          int                   `json:"failed"`
	LocalFreedBytes uint64                `json:"local_freed_bytes"`
	Items           []categoryArchiveItem `json:"items"`
	Attribution     string                `json:"attribution"`
}

// withCategoryArchives adds one pinned, expiry-enabled workspace archive rule
// per active category archive receipt. A receipt is active only while its
// category is still configured with the same kind, root and archive
// directory, and no policy fact (KEEP, protect.paths, explicit rules,
// report-only roots, ...) refuses its path; otherwise its path simply has no
// archive authority and stays local.
func withCategoryArchives(ctx context.Context, paths config.Paths, policy config.Policy) (config.Policy, error) {
	if !policy.HasArchiveCategories() {
		return policy, nil
	}
	records, err := store.ReadCategoryArchives(ctx, paths.DatabaseFile)
	if err != nil {
		return config.Policy{}, fmt.Errorf("category archive receipts: %w", err)
	}
	// An unexpired keep reply also holds an already archived item: its rule
	// gets no local-expiry authority, so it is not quarantined or deleted.
	keeps, err := activeKeeps(ctx, paths, time.Now())
	if err != nil {
		return config.Policy{}, fmt.Errorf("stale report keeps: %w", err)
	}
	rules := append([]config.WorkspaceArchiveRule(nil), policy.WorkspaceArchives...)
	for _, record := range records {
		if _, kept := keeps[record.Path]; kept {
			continue
		}
		if rule, inactive := activeCategoryRule(policy, record); inactive == "" {
			rules = append(rules, rule)
		}
	}
	policy.WorkspaceArchives = rules
	return policy, nil
}

// activeCategoryRule rebuilds the pinned rule of record, or reports why the
// receipt carries no local-expiry authority under policy.
func activeCategoryRule(policy config.Policy, record store.CategoryArchive) (config.WorkspaceArchiveRule, string) {
	category, ok := policy.ArchiveCategory(record.Category, record.Kind)
	switch {
	case !ok:
		return config.WorkspaceArchiveRule{}, "its category is no longer configured"
	case string(category.Kind) != record.Kind:
		return config.WorkspaceArchiveRule{}, "its category kind changed"
	case category.Archive.Directory != record.ArchiveDirectory:
		return config.WorkspaceArchiveRule{}, "its category archive directory changed"
	case !inCategoryRoot(category, record.Path):
		return config.WorkspaceArchiveRule{}, "its path is no longer a unit of a category root"
	case record.RestoredByOwner:
		return config.WorkspaceArchiveRule{}, "its quarantine was restored after archiving; it stays local until it changes, idles again and is archived anew"
	case record.Withdrawn:
		return config.WorkspaceArchiveRule{}, "it was restored from its archive; it stays local until it changes, idles again and is archived anew"
	}
	if refusals := unitArchiveRefusals(policy, category.Kind, record.Path); len(refusals) != 0 {
		return config.WorkspaceArchiveRule{}, strings.Join(refusals, "; ")
	}
	// A version that became one of the newest after it was archived keeps
	// no quarantine or expiry authority.
	if category.Kind == config.CategoryVersionedWork {
		if reason := versionedRetention(category, record.Path, policy.Protect.Guard()); reason != "" {
			return config.WorkspaceArchiveRule{}, reason
		}
	}
	// A transcript archived on its own moves only while no session directory
	// shares its stem; once one exists the two are one unit again, archived
	// together under that directory.
	if stem, transcript := strings.CutSuffix(record.Path, ".jsonl"); category.Kind == config.CategoryOMPSessions && transcript {
		if _, err := os.Lstat(stem); !errors.Is(err, fs.ErrNotExist) {
			return config.WorkspaceArchiveRule{}, "its session directory " + filepath.Base(stem) + " exists (or cannot be checked); the transcript moves only with it"
		}
	}
	rule := categoryRule(category, record.Name, record.Path, record.Owner, record.Release)
	rule.LocalExpiryEnabled = true
	rule.Archive.Manifest, rule.Archive.ManifestSHA256 = record.Manifest, record.ManifestSHA256
	return rule, ""
}

// categoryRule is the workspace archive rule a category item is archived
// and bound under. Its rule hash covers name, path, companion, owner,
// release and the archive directory. The companion and the live mentions
// follow from the kind and the path alone.
func categoryRule(category config.WorkspaceArchiveCategory, name, path, owner, release string) config.WorkspaceArchiveRule {
	return config.WorkspaceArchiveRule{
		Name: name, Path: path, Owner: owner, Release: release,
		Companion: category.Kind.UnitCompanion(path), Mentions: category.Kind.UnitMentions(path),
		DependentRoots: []string{}, LocalRetention: category.LocalRetention,
		Archive: config.WorkspaceArchiveDestination{
			Directory:         category.Archive.Directory,
			ExpectMountSource: category.Archive.ExpectMountSource,
			ExpectFSType:      category.Archive.ExpectFSType,
		},
	}
}

// inCategoryRoot reports whether path is a unit of one of category's roots:
// directly inside it, or "<project>/<session>" for OMP sessions.
func inCategoryRoot(category config.WorkspaceArchiveCategory, path string) bool {
	_, ok := category.ItemRoot(path)
	return ok
}

// unitArchiveRefusals is CategoryArchiveRefusals for the unit at path and
// for its companion: a KEEP or protection of either keeps both.
func unitArchiveRefusals(policy config.Policy, kind config.WorkspaceArchiveCategoryKind, path string) []string {
	out := policy.CategoryArchiveRefusals(path)
	if companion := kind.UnitCompanion(path); companion != "" {
		for _, reason := range policy.CategoryArchiveRefusals(companion) {
			out = append(out, fmt.Sprintf("companion %s: %s", filepath.Base(companion), reason))
		}
	}
	return out
}

// categoryItemName derives a plain, unique archive name from the category,
// the item's base name and a hash of its path and the run that archived it,
// so a later re-archive of the same path never reuses or replaces outputs.
func categoryItemName(category, path, runID string) string {
	base := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-' {
			return r
		}
		return '_'
	}, filepath.Base(path))
	if len(base) > 40 {
		base = base[:40]
	}
	sum := sha256.Sum256([]byte(path + "\x00" + runID))
	return category + "-" + base + "-" + hex.EncodeToString(sum[:])[:12]
}

// categoryKindOf maps an observed entry onto the one category kind it could
// belong to, or explains why it belongs to none.
func categoryKindOf(entry core.Entry) (config.WorkspaceArchiveCategoryKind, string) {
	switch {
	case entry.Kind != core.EntryKindDirectory:
		return "", fmt.Sprintf("only ordinary directories are category items, not a %s", entry.Kind)
	case entry.Git == nil:
		return config.CategoryRootScratch, ""
	case entry.Git.Bare:
		return "", "bare repositories are never category items"
	case entry.Git.WorktreeOf != "":
		return config.CategoryMergedWorktrees, ""
	default:
		return config.CategoryPushedClones, ""
	}
}

// stateStoreUnit decides whether an entry of an omp_sessions or
// gitmoot_job_logs root is one of its units, or explains why not. isDir
// reports whether a sibling path was observed as a directory: an OMP
// transcript beside its session directory is part of that unit (skip), and
// a transcript whose directory is gone is a unit by itself.
func stateStoreUnit(kind config.WorkspaceArchiveCategoryKind, entry core.Entry, isDir func(string) bool) (reason string, skip bool) {
	switch kind {
	case config.CategoryGitmootJobLogs:
		if entry.Kind != core.EntryKindFile {
			return fmt.Sprintf("only regular files are %s units, not a %s", kind, entry.Kind), false
		}
	case config.CategoryOMPSessions:
		stem, transcript := strings.CutSuffix(entry.Path, ".jsonl")
		switch {
		case transcript && isDir(stem):
			return "", true
		case entry.Kind == core.EntryKindDirectory && !transcript, entry.Kind == core.EntryKindFile && transcript:
		default:
			return fmt.Sprintf("only session directories and .jsonl transcripts are %s units, not this %s", kind, entry.Kind), false
		}
	}
	return "", false
}

// unitEntry is the observation of a state-store unit: a regular file's own
// size and mtime are exact, and an OMP session's transcript adds its bytes
// and its mtime to its directory's. Every other fact stays the primary's.
func unitEntry(entry core.Entry, companion *core.Entry) core.Entry {
	if entry.Kind == core.EntryKindFile {
		entry.SizeIsDeep, entry.SizeIsLowerBound, entry.LatestModifiedAt = true, false, entry.ModifiedAt
	}
	if companion != nil {
		entry.SizeBytes += companion.SizeBytes
		if !entry.LatestModifiedAt.IsZero() && companion.ModifiedAt.After(entry.LatestModifiedAt) {
			entry.LatestModifiedAt = companion.ModifiedAt
		}
	}
	return entry
}

// categorySpecs is the category run's observation: every category root
// (and, when releases are archived, every report root) one level deep. An
// omp_sessions root is replaced by its project directories, each one level
// deep, so its units are entries and the projects themselves are not sized.
// A projects listing that cannot be read, or exceeds limits.max_dir_entries,
// fails the run rather than silently dropping sessions. An
// omp_session_artifacts root is walked by its own run
// (archiveSessionArtifacts), so it adds no spec.
func categorySpecs(policy config.Policy, releases bool) ([]collect.RootSpec, error) {
	var roots []string
	sessionRoots := map[string]bool{}
	for _, category := range policy.WorkspaceArchiveCategories {
		if category.Kind == config.CategoryOMPSessionArtifacts {
			continue
		}
		roots = append(roots, category.Roots...)
		for _, root := range category.Roots {
			sessionRoots[root] = sessionRoots[root] || category.Kind.UnitDepth() == 2
		}
	}
	if releases {
		roots = append(roots, policy.Report.Roots...)
	}
	var specs []collect.RootSpec
	add := func(spec collect.RootSpec) {
		if !slices.ContainsFunc(specs, func(have collect.RootSpec) bool { return have.Path == spec.Path }) {
			specs = append(specs, spec)
		}
	}
	noEntry := policy.Protect.Guard()
	for _, root := range roots {
		for _, configured := range policy.Roots {
			if configured.Path != root {
				continue
			}
			spec := rootSpec(configured, scanOptions{})
			spec.MaxDepth = 1
			if !sessionRoots[root] {
				add(spec)
				continue
			}
			if noEntry.Leads(root) {
				return nil, fmt.Errorf("list OMP session projects of %s: %s", root, noentry.Reason)
			}
			projects, err := os.ReadDir(root)
			if err != nil {
				return nil, fmt.Errorf("list OMP session projects: %w", err)
			}
			if len(projects) > policy.Limits.MaxDirEntries {
				return nil, fmt.Errorf("%s holds %d entries, above limits.max_dir_entries %d; no session is selected from a partial listing", root, len(projects), policy.Limits.MaxDirEntries)
			}
			for _, project := range projects {
				// Only real project directories hold sessions; a symlink is
				// never followed into another tree.
				path := filepath.Join(root, project.Name())
				if project.IsDir() && !strings.HasPrefix(project.Name(), ".") && !noEntry.Leads(path) {
					sessions := spec
					sessions.Path = path
					add(sessions)
				}
			}
		}
	}
	return specs, nil
}

// categoryGitRefusals is the per-kind Git gate: nothing dirty, stashed,
// locked or unpublished, publication measured, metadata intact and ignored
// contents accounted for.
func categoryGitRefusals(git *core.GitState) []string {
	if git == nil {
		return nil
	}
	if git.Degraded {
		return []string{"Git state is degraded: " + git.DegradedReason}
	}
	var out []string
	if git.DirtyFiles > 0 {
		out = append(out, fmt.Sprintf("%d uncommitted change(s)", git.DirtyFiles))
	}
	if git.Stashes > 0 {
		out = append(out, fmt.Sprintf("%d stash entr(ies)", git.Stashes))
	}
	if git.Locked {
		out = append(out, "a Git lock file is present")
	}
	switch {
	case !git.PublicationKnown:
		out = append(out, "publication against remote-tracking branches was not measured")
	case git.UnpublishedCommits > 0:
		out = append(out, fmt.Sprintf("%d commit(s) are not on any remote-tracking branch", git.UnpublishedCommits))
	}
	if !git.ContentsKnown {
		reason := git.ContentsProtection
		if reason == "" {
			reason = "ignored worktree contents have not been proven reconstructible"
		}
		out = append(out, reason)
	}
	return out
}

// categoryRefusals lists every reason entry may not be archived under
// category: policy facts, the full safety verdict (collected protections,
// unknown evidence, Git state, protected paths, sensitive names, live
// databases, durable evidence), the Git gate, and the size and idle bounds
// from the bounded deep walk. For a unit with a companion, entry and verdict
// already cover both (see mergeCompanion).
func categoryRefusals(policy config.Policy, category config.WorkspaceArchiveCategory, entry core.Entry, verdict core.Verdict, now time.Time) []string {
	out := unitArchiveRefusals(policy, category.Kind, entry.Path)
	seen := map[string]bool{}
	gitRefused := false
	for _, protection := range verdict.Protections {
		if protection.Kind == core.ProtectArchiveOnlyRoot && inCategoryRoot(category, entry.Path) {
			// The owner approved this category for its archive_only root;
			// every other protection still refuses.
			continue
		}
		gitRefused = gitRefused || protection.Source == core.SourceGit
		reason := fmt.Sprintf("%s: %s", protection.Kind, protection.Reason)
		if !seen[reason] {
			seen[reason] = true
			out = append(out, reason)
		}
	}
	if !gitRefused {
		out = append(out, categoryGitRefusals(entry.Git)...)
	}
	switch {
	case !entry.SizeIsDeep || entry.SizeIsLowerBound:
		out = append(out, "tree size is unknown or partial; the bounded deep walk did not finish")
	case entry.SizeBytes > category.MaxBytesPerItem:
		out = append(out, fmt.Sprintf("tree holds %d bytes, above max_bytes_per_item %d", entry.SizeBytes, category.MaxBytesPerItem))
	}
	switch idle := now.Sub(entry.LatestModifiedAt); {
	case entry.LatestModifiedAt.IsZero():
		out = append(out, "newest modification in the tree is unknown; the bounded deep walk did not finish")
	case idle < category.Idle.Duration():
		out = append(out, fmt.Sprintf("changed %s ago; %s requires %s idle", idle.Truncate(time.Second), category.Kind, category.Idle))
	}
	return out
}

// presentVersions lists the distinct versions of the directories directly
// inside a versioned_work category's roots right now. Any directory counts,
// so a Git checkout of a newer version also protects older plain folders.
func presentVersions(category config.WorkspaceArchiveCategory, noEntry noentry.Guard) (map[int64]bool, error) {
	seen := map[int64]bool{}
	for _, root := range category.Roots {
		if noEntry.Leads(root) {
			return nil, fmt.Errorf("%s: %s", root, noentry.Reason)
		}
		entries, err := os.ReadDir(root)
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			if version, ok := category.Version(entry.Name()); ok {
				seen[version] = true
			}
		}
	}
	return seen, nil
}

// versionedRetention reports why a versioned_work path must stay local now,
// or "" when it may be archived or expire.
func versionedRetention(category config.WorkspaceArchiveCategory, path string, noEntry noentry.Guard) string {
	version, ok := category.Version(filepath.Base(path))
	if !ok {
		return "its name no longer matches the category pattern"
	}
	present, err := presentVersions(category, noEntry)
	if err != nil {
		return fmt.Sprintf("current versions could not be listed: %v", err)
	}
	// Rank this version among those present plus itself, so a quarantined
	// version whose source is gone is still judged against the current keep.
	higher := 0
	for v := range present {
		if v > version {
			higher++
		}
	}
	if higher < category.KeepNewest {
		return fmt.Sprintf("version %d is among the %d newest versions, which are kept", version, category.KeepNewest)
	}
	return ""
}

// categoryPreflight re-reads the policy file before and after the slow copy:
// a withdrawn or changed category, or a KEEP/protection added meanwhile,
// refuses the archive and leaves the original untouched.
func categoryPreflight(paths config.Paths, category config.WorkspaceArchiveCategory, path string) error {
	current, err := config.LoadPolicy(paths)
	if err != nil {
		return fmt.Errorf("policy recheck refused category archive: %w", err)
	}
	latest, ok := current.ArchiveCategory(category.Name, string(category.Kind))
	if !ok || latest.Kind != category.Kind || latest.Archive != category.Archive || latest.LocalRetention != category.LocalRetention ||
		!inCategoryRoot(latest, path) {
		return fmt.Errorf("archive category %q was withdrawn or changed during archiving; original retained", category.Name)
	}
	if refusals := unitArchiveRefusals(current, category.Kind, path); len(refusals) != 0 {
		return fmt.Errorf("policy now refuses %s: %s; original retained", path, strings.Join(refusals, "; "))
	}
	return nil
}

// archiveCategories selects, inspects and (unless dryRun) archives category
// items. It never removes anything: archived items reach quarantine and
// expiry only through the pinned rules withCategoryArchives derives from the
// receipts recorded here. Per-item failures are reported on their item and
// joined into the returned error; the run continues with the next item.
func archiveCategories(ctx context.Context, e *env, paths config.Paths, policy config.Policy, dryRun bool) (categoryArchiveReport, error) {
	now := time.Now().UTC()
	report := categoryArchiveReport{Mode: "category_archive", DryRun: dryRun, RunID: "category-" + now.Format("20060102T150405.000000000Z"), Status: "preview", Items: []categoryArchiveItem{},
		Attribution: "Category archive creation copies data and frees no source bytes. Archived items reach quarantine only after their local retention, through the ordinary quarantine and expiry engine."}
	if !policy.HasArchiveCategories() {
		return report, errors.New("no workspace_archive_categories are configured and report.release_action is not archive")
	}
	var db *store.Store
	if !dryRun {
		if err := config.EnsureDir(paths.StateDir); err != nil {
			return report, err
		}
		unlock, err := lockApply(ctx, paths.StateDir)
		if err != nil {
			return report, err
		}
		defer unlock()
		if db, err = store.Open(ctx, paths.DatabaseFile); err != nil {
			return report, err
		}
		defer db.Close()
	}
	records, err := store.ReadCategoryArchives(ctx, paths.DatabaseFile)
	if err != nil {
		return report, fmt.Errorf("category archive receipts: %w", err)
	}
	recorded := make(map[string]store.CategoryArchive, len(records))
	for _, record := range records {
		recorded[record.Path] = record
	}
	releases, err := archivableReleases(ctx, paths, policy)
	if err != nil {
		return report, fmt.Errorf("stale report replies: %w", err)
	}
	keeps, err := activeKeeps(ctx, paths, now)
	if err != nil {
		return report, fmt.Errorf("stale report keeps: %w", err)
	}
	if len(policy.WorkspaceArchiveCategories) == 0 && len(releases) == 0 {
		if !dryRun {
			report.Status = "completed"
		}
		return report, nil
	}

	// One fresh, deep, depth-1 observation of every category root (and, with
	// releases to archive, every report root) with the policy file alone:
	// existing category pins must not shape selection. Every candidate gets
	// its own deep-size budget, so a few large siblings cannot leave the rest
	// of a root unmeasured (and so unselectable). An omp_sessions root is
	// observed one project directory at a time, so only sessions are sized.
	specs, err := categorySpecs(policy, len(releases) != 0)
	if err != nil {
		return report, err
	}
	engine := cleanupEngine(e, nil, paths, policy)
	var observed collect.Result
	if len(specs) != 0 {
		options := engine.Collect
		options.Roots, options.DeepSize, options.DeepSizePerEntry = specs, true, true
		if observed, err = collect.Run(ctx, options); err != nil {
			return report, err
		}
	}
	noEntry := policy.Protect.Guard()
	safetyPolicy := enginePolicy(paths, policy)
	// Herdr configured but not answering leaves every OMP session unknown:
	// each is a failure of this run, not a refusal (v0.1.20 split).
	var failures []error
	herdrGap := collect.HerdrGap(observed.Reports)
	releaseOwners := releaseOwnerAttribution(ctx, policy, releases)
	byPath := make(map[string]int, len(observed.Entries))
	for i, entry := range observed.Entries {
		byPath[entry.Path] = i
	}

	type pending struct {
		item     int
		newest   time.Time
		category config.WorkspaceArchiveCategory
		release  *store.ReportReply
	}
	queues := map[string][]pending{}
	for _, entry := range observed.Entries {
		parent := filepath.Dir(entry.Path)
		kind, reason := categoryKindOf(entry)
		var (
			category  *config.WorkspaceArchiveCategory
			release   *store.ReportReply
			companion *core.Entry
		)
		if reply, ok := releases[entry.Path]; ok && slices.Contains(policy.Report.Roots, parent) {
			// An owner's release takes the item out of any category: it is
			// archived as released, or not at all.
			release = &reply
			if releaseCategory, ok := policy.Report.ReleaseCategory(kind); ok {
				category = &releaseCategory
			}
		} else {
			var matching []config.WorkspaceArchiveCategory
			for _, candidate := range policy.WorkspaceArchiveCategories {
				if inCategoryRoot(candidate, entry.Path) {
					matching = append(matching, candidate)
				}
			}
			if len(matching) == 0 {
				continue
			}
			// A state-store root belongs to its one category, whose kind
			// alone decides what its units are.
			if owning := matching[0]; owning.Kind.StateStore() {
				var skip bool
				reason, skip = stateStoreUnit(owning.Kind, entry, func(path string) bool {
					i, ok := byPath[path]
					return ok && observed.Entries[i].Kind == core.EntryKindDirectory
				})
				if skip {
					continue // an OMP transcript, reported with its session
				}
				if path := owning.Kind.UnitCompanion(entry.Path); reason == "" && path != "" {
					if i, ok := byPath[path]; ok {
						companion = &observed.Entries[i]
						if companion.Kind != core.EntryKindFile {
							reason = fmt.Sprintf("its transcript %s is a %s, not a regular file", filepath.Base(path), companion.Kind)
						}
					}
				}
				if reason == "" {
					category, kind = &matching[0], owning.Kind
				}
			}
			// A versioned_work pattern is more specific than root_scratch
			// for the same plain directory, so it is matched first.
			if kind == config.CategoryRootScratch {
				for i := range matching {
					if _, ok := matching[i].Version(filepath.Base(entry.Path)); ok && matching[i].Kind == config.CategoryVersionedWork {
						category, kind = &matching[i], config.CategoryVersionedWork
						break
					}
				}
			}
			for i := range matching {
				if category == nil && kind != "" && matching[i].Kind == kind {
					category = &matching[i]
					break
				}
			}
			if category == nil && reason == "" {
				reason = fmt.Sprintf("a %s item matches no category configured for %s", kind, parent)
			}
		}
		if category != nil && category.Kind.StateStore() {
			entry = unitEntry(entry, companion)
		}
		item := categoryArchiveItem{Path: entry.Path, Status: categoryRefused, SizeBytes: entry.SizeBytes, SizeKnown: entry.SizeIsDeep && !entry.SizeIsLowerBound}
		if entry.Git != nil {
			item.PublishedSecrets = entry.Git.PublishedSecrets
		}
		if companion != nil {
			item.Companion = companion.Path
		}
		if !entry.LatestModifiedAt.IsZero() {
			newest := entry.LatestModifiedAt.UTC()
			item.NewestModifiedAt = &newest
			item.IdleFor = now.Sub(newest).Truncate(time.Second).String()
		}
		if category == nil {
			item.Reasons = []string{reason}
			report.Items = append(report.Items, item)
			continue
		}
		item.Category, item.Kind = category.Name, string(category.Kind)
		if herdrGap != nil && (entry.Kind == core.EntryKindDirectory || policy.Collectors.Herdr.Reaches(entry.Path, false)) {
			item.Status, item.Reasons = categoryFailed, []string{herdrGap.Error()}
			failures = append(failures, fmt.Errorf("%s: %w", item.Path, herdrGap))
			report.Items = append(report.Items, item)
			continue
		}
		if category.Kind == config.CategoryVersionedWork {
			if reason := versionedRetention(*category, entry.Path, noEntry); reason != "" {
				item.Reasons = []string{reason}
				report.Items = append(report.Items, item)
				continue
			}
		}
		record, ok := recorded[entry.Path]
		if ok && category.Kind.UnitCompanion(entry.Path) != "" && record.Unchanged(entry.LatestModifiedAt) {
			// Removing or replacing a transcript changes its project
			// directory, not the session: compare it with the archive's
			// record before trusting the session's timestamps.
			changed, err := companionChanged(ctx, policy, record, companion)
			if err != nil {
				item.Reasons = []string{"its archived transcript record could not be compared: " + err.Error()}
				report.Items = append(report.Items, item)
				continue
			}
			ok = !changed
		}
		if ok && record.Unchanged(entry.LatestModifiedAt) {
			item.Status, item.Name = categoryAlreadyArchived, record.Name
			follow := "its local retention and quarantine follow that archive"
			if keep, kept := keeps[entry.Path]; kept {
				// loadPolicy withholds a kept item's pinned rule.
				follow = fmt.Sprintf("it has no local expiry authority: kept by %s (report reply %d)", keep.Role, keep.Sequence)
			} else if _, inactive := activeCategoryRule(policy, record); inactive != "" {
				follow = "it has no local expiry authority: " + inactive
			}
			item.Reasons = []string{fmt.Sprintf("archived as %s at %s and unchanged since; %s", record.Name, record.CreatedAt.Format(time.RFC3339), follow)}
			report.Items = append(report.Items, item)
			continue
		}
		if keep, ok := keeps[entry.Path]; ok {
			until := "with no end date"
			if keep.Until != nil {
				until = "until " + keep.Until.Format(time.RFC3339)
			}
			item.Reasons = []string{fmt.Sprintf("kept by %s (report reply %d) %s", keep.Role, keep.Sequence, until)}
			report.Items = append(report.Items, item)
			continue
		}
		if release != nil {
			if void := releaseVoid(*release, entry, releaseOwners.owner(entry.Path)); void != "" {
				item.Reasons = []string{fmt.Sprintf("release by %s (reply %d) is void: %s", release.Role, release.Sequence, void)}
				report.Items = append(report.Items, item)
				continue
			}
			if active := releaseOwners.active(entry.Path); active != "" {
				item.Reasons = []string{"released item is in use: " + active}
				report.Items = append(report.Items, item)
				continue
			}
		}
		entry.Class = plan.Classify(entry, policy).Class
		verdict := safety.Evaluate(safety.Input{Entry: entry, Policy: safetyPolicy, Now: now})
		if companion != nil {
			// The transcript moves with its session: anything that protects
			// it protects the unit.
			own := *companion
			own.Class = plan.Classify(own, policy).Class
			verdict.Protections = append(verdict.Protections, safety.Evaluate(safety.Input{Entry: own, Policy: safetyPolicy, Now: now}).Protections...)
		}
		if item.Reasons = categoryRefusals(policy, *category, entry, verdict, now); len(item.Reasons) == 0 {
			queues[category.Name] = append(queues[category.Name], pending{len(report.Items), entry.LatestModifiedAt, *category, release})
		}
		report.Items = append(report.Items, item)
	}

	// Every category rule (released report items included) searches every
	// inventory root for dependents, so one snapshot walk of them serves every
	// candidate of this run instead of one bounded walk per candidate. Built
	// only when there is a candidate.
	var dependents *workspacearchive.DependentIndex
	herdr := newHerdrRecheck(policy)
	order := make([]string, 0, len(policy.WorkspaceArchiveCategories)+1)
	for _, category := range policy.WorkspaceArchiveCategories {
		order = append(order, category.Name)
	}
	order = append(order, config.ReportReleaseCategory)
	for _, categoryName := range order {
		queue := queues[categoryName]
		// Oldest first: the longest-idle items are archived before newer ones.
		sort.SliceStable(queue, func(i, j int) bool {
			if !queue[i].newest.Equal(queue[j].newest) {
				return queue[i].newest.Before(queue[j].newest)
			}
			return report.Items[queue[i].item].Path < report.Items[queue[j].item].Path
		})
		// Only an item that is (or would be) copied uses one of the places: a
		// refused item stays in the queue and must not hold back the rest.
		used := 0
		for _, next := range queue {
			category := next.category
			item := &report.Items[next.item]
			if used >= category.MaxItemsPerCycle {
				item.Status = categoryDeferred
				item.Reasons = []string{fmt.Sprintf("max_items_per_cycle %d reached; retried next cycle", category.MaxItemsPerCycle)}
				continue
			}
			if err := ctx.Err(); err != nil {
				item.Status, item.Reasons = categoryDeferred, []string{err.Error()}
				continue
			}
			name := categoryItemName(category.Name, item.Path, report.RunID)
			owner := config.CategoryOwnerPrefix + category.Name
			release := owner + "@" + report.RunID
			path := item.Path
			preflight := func() error { return categoryPreflight(paths, category, path) }
			if next.release != nil {
				reply := *next.release
				release = fmt.Sprintf("%s@report-reply-%d", reply.Role, reply.Sequence)
				preflight = func() error {
					if err := categoryPreflight(paths, category, path); err != nil {
						return err
					}
					return releaseStillEffective(ctx, paths, reply)
				}
			}
			// Herdr is asked again before the copy and before publication
			// for an item that could move a session (a session unit, or a
			// directory holding a store) or a seat's working directory: a
			// queued item can wait behind earlier copies long after the
			// run's observation.
			withHerdr := preflight
			preflight = func() error {
				if err := withHerdr(); err != nil {
					return err
				}
				return herdr.check(ctx, path)
			}
			rule := categoryRule(category, name, item.Path, owner, release)
			scope := workspacearchive.BindingScope(ctx, policy, rule, policy.Collectors.ProcRoot, &dependents)
			if err := dependents.Err(); err != nil {
				// Certain to be refused: do not scan the tree first.
				item.Reasons = []string{"archive inspection refused: " + err.Error()}
				continue
			}
			inspection, err := workspacearchive.Inspect(ctx, rule, scope)
			item.PublishedNameMatches = inspection.PublishedNameMatches
			if len(inspection.PublishedSecrets) > 0 {
				item.PublishedSecrets = inspection.PublishedSecrets
			}
			switch {
			case err != nil:
				item.Reasons = []string{"archive inspection refused: " + err.Error()}
			case inspection.ContentBytes > category.MaxBytesPerItem:
				item.Reasons = []string{fmt.Sprintf("archive content is %d bytes, above max_bytes_per_item %d", inspection.ContentBytes, category.MaxBytesPerItem)}
			case inspection.LinkedWorktree != (category.Kind == config.CategoryMergedWorktrees):
				item.Reasons = []string{"archive inspection disagrees with the category kind about the linked-worktree history pointer"}
			}
			if len(item.Reasons) != 0 {
				continue
			}
			if dryRun {
				used++
				item.Status, item.Name = categoryWouldArchive, name
				continue
			}
			binding, err := createCategoryArchive(ctx, db, paths, category, rule, scope, report.RunID, preflight)
			var live *herdrRefusal
			if errors.As(err, &live) {
				item.Reasons = []string{live.Error() + "; original retained"}
				continue
			}
			used++
			if err != nil {
				item.Status, item.Reasons = categoryFailed, []string{err.Error()}
				failures = append(failures, fmt.Errorf("%s: %w", item.Path, err))
				continue
			}
			item.Status, item.Name, item.Binding = categoryArchived, name, binding
		}
	}
	// Without a complete index every candidate was refused, night after night:
	// that is a failure of the run, not a finding about the items.
	if dependents != nil && dependents.Err() != nil {
		failures = append(failures, fmt.Errorf("every category item that needs the dependent index was refused: %w", dependents.Err()))
	}
	// Session artifact batches come last: a session folder omp_sessions
	// archives whole in this run is left to it.
	failures = append(failures, archiveSessionArtifacts(ctx, db, paths, policy, &report, now, dryRun)...)
	for _, item := range report.Items {
		switch item.Status {
		case categoryRefused:
			report.Refused++
		case categoryAlreadyArchived:
			report.AlreadyArchived++
		case categoryDeferred:
			report.Deferred++
		case categoryWouldArchive:
			report.WouldArchive++
		case categoryArchived:
			report.Archived++
		case categoryFailed:
			report.Failed++
		}
	}
	if !dryRun {
		report.Status = "completed"
		if len(failures) != 0 {
			report.Status = "completed_with_failures"
		}
	}
	return report, errors.Join(failures...)
}

// createCategoryArchive runs the verified copy-only Create under a capacity
// activity receipt and records the pinned manifest in Janitor's state.
// preflight runs before and after the copy; any error retains the original.
func createCategoryArchive(ctx context.Context, db *store.Store, paths config.Paths, category config.WorkspaceArchiveCategory, rule config.WorkspaceArchiveRule, scope workspacearchive.Scope, runID string, preflight func() error) (*workspacearchive.Binding, error) {
	monitor, err := startCapacityActivity(ctx, db, "verified_archive", rule.Name, rule.Path, rule.Owner, rule.Archive.Directory, activityVolume)
	if err != nil {
		return nil, err
	}
	monitor.activity.Attempted = 1
	m, binding, err := workspacearchive.Create(ctx, rule, scope, preflight)
	if err == nil {
		// The unit's companion counts as a member: a transcript written
		// after its session directory is what makes the unit newest.
		members := m.Members
		if m.Companion != nil {
			members = append(slices.Clip(members), *m.Companion)
		}
		err = db.Write(ctx, func(tx *store.Tx) error {
			return tx.RecordCategoryArchive(ctx, store.CategoryArchive{
				Name: rule.Name, Category: category.Name, Kind: string(category.Kind), Path: rule.Path,
				Owner: rule.Owner, Release: rule.Release, RunID: runID, ArchiveDirectory: rule.Archive.Directory,
				Manifest: binding.Manifest, ManifestSHA256: binding.ManifestSHA256,
				ContentBytes: m.ContentBytes, Members: len(members), CreatedAt: m.CreatedAt, RecordedAt: time.Now().UTC(),
				TreeModifiedAt: newestMember(members),
			})
		})
		if err != nil {
			err = fmt.Errorf("verified archive %s was created but its receipt was not recorded, so it has no expiry authority: %w", binding.Manifest, err)
		} else {
			monitor.activity.Completed = 1
		}
	}
	if err := monitor.finish(ctx, err); err != nil {
		return nil, err
	}
	return binding, nil
}

// herdrRecheck asks herdr afresh at each archive preflight (before the
// copy and before publication) for directories and session-store units;
// one answer takes about 30 ms and a run archives at most
// max_items_per_cycle items per category. Nil (herdr not configured)
// checks nothing.
type herdrRecheck struct {
	cfg     *config.HerdrCollector
	timeout time.Duration
}

func newHerdrRecheck(policy config.Policy) *herdrRecheck {
	if policy.Collectors.Herdr == nil {
		return nil
	}
	return &herdrRecheck{cfg: policy.Collectors.Herdr, timeout: policy.Limits.CommandTimeout.Duration()}
}

// herdrRefusal is a live session or configured seat directory found at an
// archive preflight: a refusal, never a failure.
type herdrRefusal struct {
	kind   core.ProtectionKind
	reason string
}

func (r *herdrRefusal) Error() string {
	return string(r.kind) + ": " + r.reason
}

// check returns a *herdrRefusal when a live herdr agent resumes a session
// that archiving path would cover (config.HerdrCollector.Reaches) or when
// a configured herdr seat's working directory lies at or inside path, and
// a plain error (a failure) when herdr gave no answer.
func (h *herdrRecheck) check(ctx context.Context, path string) error {
	if h == nil {
		return nil
	}
	info, err := os.Lstat(path)
	isDir := err == nil && info.IsDir()
	reachesSession := h.cfg.Reaches(path, isDir)
	if !isDir && !reachesSession {
		return nil
	}
	sessions, err := collect.ListHerdrSessions(ctx, h.cfg, h.timeout)
	if err != nil {
		return fmt.Errorf("herdr agent list is unknown, so %s is not archived: %w", path, err)
	}
	if reachesSession {
		if live := sessions.Holds(path); live != "" {
			return &herdrRefusal{kind: core.ProtectLiveAgentSession, reason: live}
		}
	}
	if isDir {
		if seat := sessions.HoldsSeat(path); seat != "" {
			return &herdrRefusal{kind: core.ProtectRegisteredAgent, reason: seat}
		}
	}
	return nil
}

// newestMember is the latest modification time among archived members, the
// same lstat timestamps the deep walk compares; zero when none is known, so
// Unchanged falls back to the archive's creation time.
func newestMember(members []workspacearchive.Member) time.Time {
	var newest int64
	for _, member := range members {
		newest = max(newest, member.ModifiedNS)
	}
	if newest <= 0 {
		return time.Time{}
	}
	return time.Unix(0, newest).UTC()
}

// runCategoryArchives is `janitor archive --categories`.
func runCategoryArchives(ctx context.Context, e *env, opts archiveOptions, format output.Format, paths config.Paths) error {
	policy, err := e.loadFilePolicy()
	if err != nil {
		return err
	}
	report, runErr := archiveCategories(ctx, e, paths, policy, opts.dryRun)
	if err := writeCategoryArchiveReport(e, format, report); err != nil {
		return errors.Join(runErr, err)
	}
	return runErr
}

func writeCategoryArchiveReport(e *env, format output.Format, report categoryArchiveReport) error {
	if format == output.FormatJSON {
		return output.WriteJSON(e.stdout, report.Mode, report)
	}
	if _, err := fmt.Fprintf(e.stdout, "mode: %s\nrun: %s\nstatus: %s\narchived: %d  would archive: %d  already archived: %d  refused: %d  deferred: %d  failed: %d\nlocal freed bytes: %d\n%s\n",
		report.Mode, report.RunID, report.Status, report.Archived, report.WouldArchive, report.AlreadyArchived, report.Refused, report.Deferred, report.Failed,
		report.LocalFreedBytes, report.Attribution); err != nil {
		return err
	}
	for _, item := range report.Items {
		category := item.Category
		if category == "" {
			category = "-"
		}
		size := "unknown"
		if item.SizeKnown {
			size = fmt.Sprintf("%d bytes", item.SizeBytes)
		}
		if item.Kind == string(config.CategoryOMPSessionArtifacts) {
			size = fmt.Sprintf("%d file(s), %s", item.Files, size)
		}
		idle := item.IdleFor
		if idle == "" {
			idle = "unknown"
		}
		if _, err := fmt.Fprintf(e.stdout, "\n%s  %s  [%s]  size %s  idle %s\n", item.Status, item.Path, category, size, idle); err != nil {
			return err
		}
		if item.Name != "" {
			if _, err := fmt.Fprintf(e.stdout, "  archive: %s\n", item.Name); err != nil {
				return err
			}
		}
		if item.CleanupID != "" {
			if _, err := fmt.Fprintf(e.stdout, "  quarantine receipt: %s\n", item.CleanupID); err != nil {
				return err
			}
		}
		for _, reason := range item.Reasons {
			if _, err := fmt.Fprintf(e.stdout, "  - %s\n", reason); err != nil {
				return err
			}
		}
	}
	return nil
}

// cycleCategoryArchives is the daily cycle's category step. The cycle report
// keeps the counts and only the items it archived or failed.
func cycleCategoryArchives(ctx context.Context, e *env, paths config.Paths) (*categoryArchiveReport, error) {
	policy, err := e.loadFilePolicy()
	if err != nil {
		return nil, err
	}
	report, err := archiveCategories(ctx, e, paths, policy, false)
	items := []categoryArchiveItem{}
	for _, item := range report.Items {
		if item.Status == categoryArchived || item.Status == categoryFailed {
			items = append(items, item)
		}
	}
	report.Items = items
	return &report, err
}

// runCategoryItemRestore verifies or restores the newest category archive of
// one path through the ordinary workspace archive verify/restore path.
func runCategoryItemRestore(ctx context.Context, e *env, opts archiveOptions, format output.Format, paths config.Paths, policy config.Policy) error {
	records, err := store.ReadCategoryArchives(ctx, paths.DatabaseFile)
	if err != nil {
		return fmt.Errorf("category archive receipts: %w", err)
	}
	for _, record := range records {
		if record.Path != opts.categoryItem {
			continue
		}
		rule := recordedRule(policy, record)
		return runWorkspaceArchiveRule(ctx, e, opts, format, paths, policy, &rule)
	}
	return fmt.Errorf("no category archive receipt for %s", opts.categoryItem)
}

// recordedRule rebuilds the pinned rule a category receipt was archived
// under. Mount expectations come from the category while it still names the
// same directory; they are never part of the archive's rule hash. The
// recorded kind decides the unit's companion, which is.
func recordedRule(policy config.Policy, record store.CategoryArchive) config.WorkspaceArchiveRule {
	category, _ := policy.ArchiveCategory(record.Category, record.Kind)
	if category.Archive.Directory != record.ArchiveDirectory {
		category = config.WorkspaceArchiveCategory{Archive: config.WorkspaceArchiveCategoryDestination{Directory: record.ArchiveDirectory}}
	}
	category.Kind = config.WorkspaceArchiveCategoryKind(record.Kind)
	rule := categoryRule(category, record.Name, record.Path, record.Owner, record.Release)
	rule.Archive.Manifest, rule.Archive.ManifestSHA256 = record.Manifest, record.ManifestSHA256
	return rule
}

// companionChanged reports whether the unit's companion (observed now, nil
// when absent) differs from the one its archive recorded: it appeared,
// disappeared, or has another type, size or modification time.
func companionChanged(ctx context.Context, policy config.Policy, record store.CategoryArchive, companion *core.Entry) (bool, error) {
	m, _, err := workspacearchive.Check(ctx, recordedRule(policy, record), false)
	if err != nil {
		return false, err
	}
	switch {
	case m.Companion == nil || companion == nil:
		return (m.Companion == nil) != (companion == nil), nil
	case companion.Kind != core.EntryKindFile || m.Companion.Type != workspacearchive.TypeFile:
		return true, nil
	default:
		return companion.SizeBytes != m.Companion.Size || companion.ModifiedAt.UnixNano() != m.Companion.ModifiedNS, nil
	}
}
