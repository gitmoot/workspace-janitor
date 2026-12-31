// Package collect turns a set of roots into evidence-backed inventory
// entries.
//
// Three rules govern every collector here:
//
//   - Bounded. Directory entries, walk depth, file bytes read, and command
//     duration all have explicit limits. Hitting a limit is reported, never
//     hidden.
//   - Fail closed. A collector that cannot observe something records unknown
//     evidence and, where the safety contract requires it, a blocking
//     protection. A failed collector never produces a clean result.
//   - Read-only and local. No file contents are interpreted beyond the small
//     service-definition files the reference collectors must parse, no
//     environment values are read, and no Git command may touch the network.
package collect

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/gitmoot/workspace-janitor/internal/config"
	"github.com/gitmoot/workspace-janitor/internal/core"
	"github.com/gitmoot/workspace-janitor/internal/noentry"
)

// Collector names as they appear in scan reports.
const (
	CollectorFilesystem = "filesystem"
	CollectorDeepSize   = "deep_size"
	CollectorGit        = "git"
	CollectorProcesses  = "processes"
	CollectorAgents     = "agents"
	CollectorServices   = "services"
	CollectorGitmoot    = "gitmoot"
	CollectorExports    = "evidence_exports"
	// CollectorHerdr asks herdr for every configured seat's working directory
	// and the OMP sessions live agents resume; it runs whenever
	// collectors.herdr is set.
	CollectorHerdr = "herdr"
	// CollectorWorkspaceArchives binds released workspaces to their pinned
	// archives; it runs only when the policy has workspace_archives.
	CollectorWorkspaceArchives = "workspace_archives"
)

// RootSpec is one discovery root and the bounds that apply inside it.
type RootSpec struct {
	Path            string
	MaxDepth        int
	FollowSymlinks  bool
	CrossFilesystem bool
	ReportOnly      bool
	ArchiveOnly     bool
	// Only, when set, restricts the returned entries to these exact paths
	// directly inside Path; it requires MaxDepth 1. The root is still listed
	// and every child is still lstat'd under the same bounds, so the
	// filesystem report is the one a full walk would give; only the
	// unselected children are left out of the result, and so out of deep
	// sizing, Git and every per-entry collector.
	Only []string
}

// Limits bounds every collector.
type Limits struct {
	GitTimeout         time.Duration
	CommandTimeout     time.Duration
	MaxEntries         int
	MaxDirEntries      int
	DeepSizeMaxEntries int
	DeepSizeMaxDepth   int
	// ArchiveVerifyTimeout is the budget of each full workspace archive
	// verification (VerifyArchiveContents), on top of CommandTimeout and
	// independent of it. Zero gives full verification no budget of its own:
	// it then shares the collector's binding budget.
	ArchiveVerifyTimeout time.Duration
}

// ServiceSources lists where the service and scheduler collectors look.
// Paths are explicit so a scan can be pointed at a fixture tree.
type ServiceSources struct {
	SystemdDirs []string
	CronPaths   []string
	PM2Dumps    []string
	ConfigFiles []string
	// GitmootPipelines is the Gitmoot database whose enabled pipelines'
	// specs name paths those pipelines run from. Empty skips it.
	GitmootPipelines string
	// StagehandDirs hold stagehand pipeline specs (*.yaml, *.yml).
	StagehandDirs []string
	// StagehandStateDir is stagehand's state directory, which holds each
	// run's work directory ($STAGEHAND_WORK).
	StagehandStateDir string
	// DockerSocket is the Docker Engine API socket whose containers'
	// compose directories, compose files and bind mounts are references.
	// Empty skips it; a missing socket means the host has no Docker.
	DockerSocket string
	// InventoryRoots are the policy's inventory roots. A run-dependent
	// stagehand path is protected by its static prefix only when that
	// prefix is neither one of them nor an ancestor of one.
	InventoryRoots []string
	// ObservedRoots are the other roots policy categories observe entries
	// through (archive category and stale-report roots). A static prefix
	// is refused when one of them, an inventory root or a scanned root
	// related to it is spelled through a symlink.
	ObservedRoots []string
}

// AgentRef is one directory a registered agent is using.
type AgentRef struct {
	Agent  string
	Path   string
	Detail string
}

// AgentSource adapts an agent registry — Gitmoot, a fleet manager, or a test
// fixture — into directory references. Implementations must be read-only and
// must return promptly; the scan bounds them with the command timeout.
type AgentSource interface {
	// Name identifies the registry in evidence and reports.
	Name() string
	// ActiveDirectories returns the directories registered agents occupy.
	ActiveDirectories(ctx context.Context) ([]AgentRef, error)
}

// Options configures one collection run.
type Options struct {
	Roots  []RootSpec
	Limits Limits
	// WorktreePolicy is the current operator policy, not a cached disposition.
	WorktreePolicy *config.Policy
	// WorktreeOrigins maps an exact quarantined pathname to its receipt source
	// for policy matching only. Git and filesystem inspection use the real path.
	WorktreeOrigins map[string]string
	// ArchiveCreationPath relaxes only the missing archive/retention gate for
	// this exact file while copying it; it never relaxes existing protections.
	ArchiveCreationPath string
	// VerifyArchiveContents is required for mutation-time recollection. Each
	// full verification runs under Limits.ArchiveVerifyTimeout.
	VerifyArchiveContents bool
	// ArchiveBindPaths, when non-nil, limits workspace archive binding to
	// these paths. Mutation-time recollection observes the target's whole
	// parent directory but uses only the target, so binding (and fully
	// verifying) every sibling's archive is wasted work; unbound siblings
	// stay protected. Nil binds every candidate.
	ArchiveBindPaths map[string]bool

	DeepSize bool
	// DeepSizePerEntry gives every sized directory its own
	// Limits.DeepSizeMaxEntries budget instead of one budget shared by its
	// root, and leaves dot-named directories unsized. Archive category
	// selection and the stale-workspace report (and its replies) set it: each
	// candidate's idle age and size must be measured on its own, and
	// dot-named entries are never candidates. Inventory scans keep the shared
	// per-root budget.
	DeepSizePerEntry bool
	Git              bool
	Processes        bool
	Services         bool
	// GitmootHome is the protected Gitmoot-managed tree. GitmootDatabase is
	// observed read-only; it never grants the generic janitor mutation rights.
	GitmootHome     string
	GitmootDatabase string

	// ProcRoot is the procfs mount to read process references from.
	ProcRoot string
	// Services holds the service and scheduler definition locations.
	ServiceSources ServiceSources
	// AgentSources are the registered-agent adapters to consult.
	AgentSources []AgentSource
	// Herdr, when set, names the herdr binary and the OMP session roots its
	// live agents' sessions protect (collectors.herdr).
	Herdr *config.HerdrCollector
	// GitBinary is the git executable to run. Empty means "git" on PATH.
	GitBinary string
	// ProjectMarkers are file names whose presence inside a directory
	// marks it as a real project, for example "go.mod". Each is checked
	// with a single lstat, so the cost is bounded by the list length.
	ProjectMarkers []string

	// Prior is the inventory of the previous scan, used for fingerprint
	// comparison. PriorScanID names it in evidence.
	Prior       []core.Entry
	PriorScanID string

	// noEntry is WorktreePolicy's protect.never_enter, resolved once by Run.
	noEntry noentry.Guard

	// Now supplies observation timestamps. Tests inject a fixed clock.
	Now func() time.Time
}

// Result is the outcome of one collection run.
type Result struct {
	// Entries are the discovered entries, ordered by path.
	Entries []core.Entry
	// Reports say which collectors ran, failed, or were skipped.
	Reports []core.CollectorReport
	// References are the process, agent, and service references observed,
	// including those naming a path no entry covers.
	References []Reference
	// ListingComplete reports that every root was listed in full and within
	// bounds. A partial filesystem report then comes only from entries that
	// could not be fully observed, each recording its unknown on itself.
	ListingComplete bool
}

// Validate reports option problems that would make a run meaningless.
func (o *Options) Validate() error {
	var errs core.FieldErrors
	if len(o.Roots) == 0 {
		errs.Add("roots", "must contain at least one root")
	}
	for i, root := range o.Roots {
		if !core.IsCanonicalPath(root.Path) {
			errs.Add(fmt.Sprintf("roots[%d].path", i), "must be an absolute, cleaned path, got %q", root.Path)
		}
		if root.MaxDepth < 1 {
			errs.Add(fmt.Sprintf("roots[%d].max_depth", i), "must be at least 1, got %d", root.MaxDepth)
		}
		if len(root.Only) != 0 && root.MaxDepth != 1 {
			errs.Add(fmt.Sprintf("roots[%d].only", i), "requires max_depth 1, got %d", root.MaxDepth)
		}
		for _, only := range root.Only {
			if !core.IsCanonicalPath(only) || filepath.Dir(only) != root.Path {
				errs.Add(fmt.Sprintf("roots[%d].only", i), "must name entries directly inside %s, got %q", root.Path, only)
			}
		}
	}
	for _, bound := range []struct {
		field string
		value int
	}{
		{"limits.max_entries", o.Limits.MaxEntries},
		{"limits.max_dir_entries", o.Limits.MaxDirEntries},
	} {
		if bound.value <= 0 {
			errs.Add(bound.field, "must be greater than zero, got %d", bound.value)
		}
	}
	if o.DeepSize {
		if o.Limits.DeepSizeMaxEntries <= 0 {
			errs.Add("limits.deep_size_max_entries", "must be greater than zero while deep sizing is enabled")
		}
		if o.Limits.DeepSizeMaxDepth <= 0 {
			errs.Add("limits.deep_size_max_depth", "must be greater than zero while deep sizing is enabled")
		}
	}
	if o.Git && o.Limits.GitTimeout <= 0 {
		errs.Add("limits.git_timeout", "must be greater than zero while the git collector is enabled")
	}
	if o.Limits.CommandTimeout <= 0 {
		errs.Add("limits.command_timeout", "must be greater than zero, got %s", o.Limits.CommandTimeout)
	}
	if o.Processes && !core.IsCanonicalPath(o.ProcRoot) {
		errs.Add("proc_root", "must be an absolute path while the process collector is enabled, got %q", o.ProcRoot)
	}
	return errs.ErrorOrNil()
}

func (o *Options) now() time.Time {
	if o.Now == nil {
		return time.Now().UTC()
	}
	return o.Now().UTC()
}

// Run executes every enabled collector and returns the inventory.
//
// A collector failure is reported, not returned: the caller still receives
// the entries that were observed, each carrying the unknowns that apply to
// it. Run returns an error only when the options themselves are unusable.
func Run(ctx context.Context, opts Options) (Result, error) {
	if err := opts.Validate(); err != nil {
		return Result{}, fmt.Errorf("collect: invalid options: %w", err)
	}
	now := opts.now()
	if opts.WorktreePolicy != nil {
		opts.noEntry = opts.WorktreePolicy.Protect.Guard()
	}

	entries, fsReports, listed := collectFilesystem(ctx, &opts, now)

	result := Result{Entries: entries, Reports: fsReports, ListingComplete: listed}
	if opts.DeepSize {
		result.Reports = append(result.Reports, collectDeepSize(ctx, &opts, entries, now))
	} else {
		result.Reports = append(result.Reports, core.CollectorReport{
			Name:   CollectorDeepSize,
			Status: core.CollectorSkipped,
			Detail: "deep sizing is opt-in; sizes are lstat metadata only",
		})
	}

	if opts.Git {
		result.Reports = append(result.Reports, collectGit(ctx, &opts, entries, now))
	} else {
		result.Reports = append(result.Reports, core.CollectorReport{
			Name:   CollectorGit,
			Status: core.CollectorSkipped,
			Detail: "git collection disabled",
		})
	}

	// Each reference collector runs under its own deadline, enforced by the
	// caller rather than by the collector's cooperation. A context alone is
	// not enough: these collectors sit on blocking syscalls — procfs reads,
	// readlink, open on a stalled filesystem — that no cancellation
	// interrupts. Enforcing the bound here means the scan finishes on time
	// and says what it could not observe.
	for _, collector := range []struct {
		name   string
		gather func(context.Context, *Options) ([]Reference, core.CollectorReport)
	}{
		{CollectorProcesses, gatherProcessReferences},
		{CollectorAgents, gatherAgentReferences},
		{CollectorServices, gatherServiceReferences},
	} {
		refs, report := runBounded(ctx, &opts, collector.name, collector.gather)
		report.Recorded = attachReferences(entries, refs, now)
		result.References = append(result.References, refs...)
		result.Reports = append(result.Reports, report)
	}
	// Herdr runs once per collection whenever collectors.herdr is set, so
	// every configured seat's working directory and every live OMP session
	// under session_roots is protected. Unanswered, every observed directory,
	// symlink, or session-store entry is unknown.
	herdrView := newHerdrView(&opts, entries)
	herdrRefs, herdrReport := runBounded(ctx, &opts, CollectorHerdr, func(ctx context.Context, opts *Options) ([]Reference, core.CollectorReport) {
		return gatherHerdrReferences(ctx, opts, herdrView)
	})
	herdrReport.Recorded = attachReferences(entries, herdrRefs, now)
	if opts.Herdr != nil {
		attachHerdrUnknowns(entries, &opts, herdrView, &herdrReport, now)
	}
	result.References = append(result.References, herdrRefs...)
	result.Reports = append(result.Reports, herdrReport)
	// Gitmoot probes a separate snapshot: a timed-out collector may still be
	// blocked in the kernel, so it must never mutate entries after Run returns.
	gitmootSnapshot := make([]core.Entry, len(entries))
	for i := range entries {
		gitmootSnapshot[i] = core.Entry{Path: entries[i].Path, Kind: entries[i].Kind}
	}
	refs, gitmootReport := runBounded(ctx, &opts, CollectorGitmoot, func(ctx context.Context, opts *Options) ([]Reference, core.CollectorReport) {
		report := collectGitmoot(ctx, opts, gitmootSnapshot, now)
		var observations []Reference
		for _, entry := range gitmootSnapshot {
			for _, evidence := range entry.Evidence {
				observations = append(observations, Reference{Path: entry.Path, Source: core.SourceJob,
					Protection: core.ProtectOwningJob, Signal: evidence.Signal, Detail: evidence.Detail})
			}
		}
		return observations, report
	})
	attachGitmootObservations(entries, refs, &gitmootReport, opts.GitmootHome, now)
	result.Reports = append(result.Reports, gitmootReport)
	if opts.WorktreePolicy != nil && len(opts.WorktreePolicy.EvidenceExports) != 0 {
		result.Reports = append(result.Reports, collectEvidenceExports(ctx, &opts, entries, now))
	}
	if opts.WorktreePolicy != nil && len(opts.WorktreePolicy.WorkspaceArchives) != 0 {
		result.Reports = append(result.Reports, collectWorkspaceArchives(ctx, &opts, entries, now))
	}

	// Overlapping roots are valid policy input, so the same path can be
	// reached twice. Merging keeps one entry per path with the union of its
	// evidence and protections, which also keeps the reported entry count
	// equal to the count the store will hold.
	result.Entries = mergeDuplicatePaths(entries)
	entries = result.Entries
	applyFingerprints(entries, opts.Prior, opts.PriorScanID, now)

	sort.SliceStable(result.Entries, func(i, j int) bool {
		return result.Entries[i].Path < result.Entries[j].Path
	})
	for i := range result.Entries {
		result.Entries[i].Normalize()
	}
	sort.SliceStable(result.Reports, func(i, j int) bool {
		return result.Reports[i].Name < result.Reports[j].Name
	})
	return result, nil
}

// Gitmoot's ledger names exact paths; reference attachment must not widen an
// external path to its parent. Timeout is unknown for every managed entry.
func attachGitmootObservations(entries []core.Entry, refs []Reference, report *core.CollectorReport, home string, now time.Time) {
	observations := make(map[string]Reference, len(refs))
	for _, ref := range refs {
		observations[ref.Path] = ref
	}
	for i := range entries {
		entry := &entries[i]
		if ref, ok := observations[entry.Path]; ok {
			if ref.Signal == "unknown:gitmoot" {
				addUnknown(entry, core.SourceJob, core.ProtectOwningJob, "gitmoot", ref.Detail, now)
			} else {
				addEvidence(entry, core.Evidence{Source: core.SourceJob, Signal: ref.Signal,
					Detail: ref.Detail, ObservedAt: now})
				addProtection(entry, core.Protection{Kind: core.ProtectOwningJob, Source: core.SourceJob,
					Reason: "Gitmoot-managed worktree; use Gitmoot's own lifecycle cleanup", Blocking: true})
			}
		} else if report.Status == core.CollectorPartial && len(refs) == 0 && core.PathWithin(entry.Path, home) {
			addUnknown(entry, core.SourceJob, core.ProtectOwningJob, "gitmoot", report.Detail, now)
			report.Recorded++
			report.Unknowns++
		}
	}
}

// Reference is a path that something outside the filesystem points at.
type Reference struct {
	Path       string
	Source     core.EvidenceSource
	Protection core.ProtectionKind
	Signal     string
	Detail     string
	// Subtree also protects every entry inside Path. It is used only where
	// the unknown part of a path is bounded by construction (a stagehand
	// run id is an integer, so a run's work stays inside <state>/runs, and
	// a path built from it stays inside the directory above it) or where
	// everything under Path is in use (a Docker bind mount's source).
	Subtree          bool
	ExportArchive    *core.ExportArchiveBinding    `json:"export_archive,omitempty"`
	WorkspaceArchive *core.WorkspaceArchiveBinding `json:"workspace_archive,omitempty"`
	// specKey is the pipeline spec field the path came from. unclean marks
	// a path spelled with a "." or ".." component (in the spec or in a
	// substituted value) or not clean once expanded.
	specKey string
	unclean bool
}

// attachReferences records each reference on every entry that contains it,
// as evidence and as a blocking protection. It returns how many references
// matched an entry.
func attachReferences(entries []core.Entry, refs []Reference, now time.Time) int {
	matched := 0
	for _, ref := range refs {
		if !core.IsCanonicalPath(ref.Path) {
			continue
		}
		hit := false
		for i := range entries {
			if !pathWithin(ref.Path, entries[i].Path) && !(ref.Subtree && pathWithin(entries[i].Path, ref.Path)) {
				continue
			}
			hit = true
			addEvidence(&entries[i], core.Evidence{
				Source:     ref.Source,
				Signal:     ref.Signal,
				Detail:     ref.Detail,
				ObservedAt: now,
			})
			addProtection(&entries[i], core.Protection{
				Kind:     ref.Protection,
				Reason:   ref.Detail,
				Source:   ref.Source,
				Blocking: true,
			})
		}
		if hit {
			matched++
		}
	}
	return matched
}

// pathWithin reports whether path is entry or lives inside it. The shared
// implementation handles the root directory, which naive prefix matching
// gets wrong.
func pathWithin(path, entry string) bool { return core.PathWithin(path, entry) }

// addEvidence appends an observation, skipping exact duplicates so repeated
// collectors do not inflate the record.
func addEvidence(entry *core.Entry, evidence core.Evidence) {
	for _, existing := range entry.Evidence {
		if existing.Source == evidence.Source && existing.Signal == evidence.Signal && existing.Detail == evidence.Detail {
			return
		}
	}
	entry.Evidence = append(entry.Evidence, evidence)
}

// addProtection appends a protection, skipping exact duplicates.
func addProtection(entry *core.Entry, protection core.Protection) {
	for _, existing := range entry.Protections {
		if existing.Kind == protection.Kind && existing.Reason == protection.Reason {
			return
		}
	}
	entry.Protections = append(entry.Protections, protection)
}

// addUnknown records something a collector could not observe. Unknown state
// is never silently dropped: it becomes evidence, and when it hides
// information the safety contract depends on, a blocking protection too.
func addUnknown(entry *core.Entry, source core.EvidenceSource, kind core.ProtectionKind, signal, detail string, now time.Time) {
	addEvidence(entry, core.Evidence{
		Source:     source,
		Signal:     core.UnknownSignalPrefix + signal,
		Detail:     detail,
		ObservedAt: now,
	})
	addProtection(entry, core.Protection{
		Kind:     kind,
		Reason:   detail,
		Source:   source,
		Blocking: true,
	})
}

// errBounded marks a bound being reached, which is reported rather than
// treated as a failure.
var errBounded = errors.New("collect: bound reached")

// runBounded runs one reference collector and enforces its deadline from the
// outside.
//
// The deadline is a wall: when it fires the caller takes whatever the
// collector has already published and otherwise reports a partial result
// with one unknown. It never waits for a collector, and it never blocks on
// one that is mid-publication.
//
// Lateness is decided by comparing the completion time against the
// effective deadline — the earlier of this collector's own and any the
// caller imposed — and additionally by whether the caller has cancelled.
// The clock comparison is needed because context cancellation is
// asynchronous: collectorCtx.Err() only becomes non-nil once the timer
// goroutine runs, so a late collector could otherwise observe a nil error
// and publish. The context check is needed because a caller may cancel with
// no deadline at all.
//
// The residual case is a collector that finished just before the deadline
// and had not yet published: it is reported as an unknown. That is the
// fail-closed direction — an unobserved reference is treated as unobserved,
// never as absence.
func runBounded(
	ctx context.Context,
	opts *Options,
	name string,
	gather func(context.Context, *Options) ([]Reference, core.CollectorReport),
) ([]Reference, core.CollectorReport) {
	return runBoundedFor(ctx, opts, name, opts.Limits.CommandTimeout, "command timeout", gather)
}

// runBoundedFor is runBounded with an explicit timeout, which the report
// names as what, for a collector of any observation type.
func runBoundedFor[T any](
	ctx context.Context,
	opts *Options,
	name string,
	timeout time.Duration,
	what string,
	gather func(context.Context, *Options) ([]T, core.CollectorReport),
) ([]T, core.CollectorReport) {
	deadline := nowFunc().Add(timeout)
	collectorCtx, cancel := context.WithDeadline(ctx, deadline)
	// The caller may impose an earlier deadline than this collector's own.
	// Honour whichever comes first, so the guard below matches the context
	// the collector actually runs under.
	if inherited, ok := collectorCtx.Deadline(); ok && inherited.Before(deadline) {
		deadline = inherited
	}
	// Cancelled by the caller, not by the collector goroutine: cancelling
	// after a publication would make the deadline look expired for a
	// collector that finished in time.
	defer cancel()

	type outcome struct {
		refs   []T
		report core.CollectorReport
	}
	// Buffered so a collector that publishes after the caller has moved on
	// never blocks on the send and never leaks.
	done := make(chan outcome, 1)
	go func() {
		refs, report := gather(collectorCtx, opts)
		if !nowFunc().Before(deadline) || collectorCtx.Err() != nil {
			// Finished at or after the deadline, or after the caller gave
			// up: the scan reports this source as unknown, so the result is
			// dropped. Both tests are needed — the clock catches the
			// cancellation lag, and the context catches a caller that
			// cancelled without a deadline at all.
			return
		}
		done <- outcome{refs: refs, report: report}
	}()

	// Test seam: lets a test hold the caller here until a chosen
	// interleaving has occurred. Nil outside tests.
	if beforeSettle != nil {
		beforeSettle()
	}

	select {
	case result := <-done:
		return result.refs, result.report
	case <-collectorCtx.Done():
		select {
		case result := <-done:
			// Published before the deadline; both outcomes were ready and a
			// plain select would have discarded this by coin flip.
			return result.refs, result.report
		default:
		}
		return nil, core.CollectorReport{
			Name:     name,
			Status:   core.CollectorPartial,
			Unknowns: 1,
			Detail: fmt.Sprintf("did not finish within the %s %s; references from this source are unknown",
				timeout, what),
		}
	}
}

// beforeSettle is nil outside tests. See runBounded.
var beforeSettle func()

// nowFunc is time.Now outside tests. It exists so a test can place a
// collector's completion on either side of the deadline without depending
// on real timing.
var nowFunc = time.Now

// appendDetail joins report details without losing the earlier one.
func appendDetail(existing, addition string) string {
	if existing == "" {
		return addition
	}
	if strings.Contains(existing, addition) {
		return existing
	}
	return existing + "; " + addition
}

// mergeDuplicatePaths collapses entries that two overlapping roots both
// produced.
//
// The surviving entry keeps the most specific root — the longest root prefix
// — so the choice does not depend on traversal order, and it takes the union
// of evidence and protections so a protection recorded under either root
// cannot be lost.
func mergeDuplicatePaths(entries []core.Entry) []core.Entry {
	index := make(map[string]int, len(entries))
	merged := make([]core.Entry, 0, len(entries))
	for _, entry := range entries {
		position, seen := index[entry.Path]
		if !seen {
			index[entry.Path] = len(merged)
			merged = append(merged, entry)
			continue
		}
		existing := &merged[position]
		if len(entry.Root) > len(existing.Root) {
			// Keep the more specific root, but not at the cost of the
			// evidence already gathered under the broader one.
			evidence, protections := existing.Evidence, existing.Protections
			*existing = entry
			existing.Evidence = evidence
			existing.Protections = protections
			for _, e := range entry.Evidence {
				addEvidence(existing, e)
			}
			for _, p := range entry.Protections {
				addProtection(existing, p)
			}
			continue
		}
		for _, e := range entry.Evidence {
			addEvidence(existing, e)
		}
		for _, p := range entry.Protections {
			addProtection(existing, p)
		}
		if entry.SizeIsDeep && !existing.SizeIsDeep {
			existing.SizeBytes = entry.SizeBytes
			existing.SizeIsDeep = true
		}
	}
	return merged
}
