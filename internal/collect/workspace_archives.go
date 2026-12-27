package collect

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/gitmoot/workspace-janitor/internal/config"
	"github.com/gitmoot/workspace-janitor/internal/core"
	"github.com/gitmoot/workspace-janitor/internal/workspacearchive"
)

// collectWorkspaceArchives is the directory counterpart of
// collectEvidenceExports. A released workspace named by a rule stays retained
// behind a blocking durable-evidence protection unless local expiry is
// enabled, its pinned archive exactly matches the current local tree, and the
// local retention measured from the manifest's creation has elapsed. Only
// then does the entry carry a WorkspaceArchive binding. Mutation-time
// recollection sets VerifyArchiveContents, so the move and the expiry both
// re-hash the archive and the local tree, including a quarantined copy,
// each under its own verification budget; one that runs out of it is
// deferred (ArchiveVerifyDeferral), never bound.
func collectWorkspaceArchives(ctx context.Context, opts *Options, entries []core.Entry, now time.Time) core.CollectorReport {
	type candidate struct {
		index     int
		path      string
		kind      core.EntryKind
		protected bool
		rule      config.WorkspaceArchiveRule
	}
	policy := opts.WorktreePolicy
	var candidates []candidate
	for i := range entries {
		original := entries[i].Path
		if source, ok := opts.WorktreeOrigins[original]; ok {
			original = source
		}
		for _, rule := range policy.WorkspaceArchives {
			if original != rule.Path {
				if core.PathWithin(rule.Path, original) {
					addProtection(&entries[i], core.Protection{Kind: core.ProtectDurableEvidence, Source: core.SourcePolicy, Blocking: true, Reason: "contains a released workspace; only its exact verified archive binding may expire it"})
				}
				if rule.Companion != "" && original == rule.Companion {
					addProtection(&entries[i], core.Protection{Kind: core.ProtectDurableEvidence, Source: core.SourcePolicy, Blocking: true, Reason: CompanionMarker(rule.Path)})
				}
				continue
			}
			category := strings.HasPrefix(rule.Owner, config.CategoryOwnerPrefix)
			protected := protectedArchivePath(original, entries[i].Kind, category, policy)
			for _, protection := range entries[i].Protections {
				if category && protection.Kind == core.ProtectArchiveOnlyRoot {
					continue // lifted below only if the archive exactly binds
				}
				protected = protected || protection.Blocking
			}
			candidates = append(candidates, candidate{i, entries[i].Path, entries[i].Kind, protected, rule})
		}
	}
	// A full verification re-reads the whole archive, which can take far
	// longer than collecting does (live 2026-11-14: a 1.5 GB tar over sshfs
	// ran out of the 48 s a 60 s command timeout left it). It runs under
	// its own budget, which extends this collector's deadline. Binds start
	// only within the command timeout's binding budget, so one budget
	// covers the last full verification to start.
	timeout, what := opts.Limits.CommandTimeout, "command timeout"
	if opts.VerifyArchiveContents && opts.Limits.ArchiveVerifyTimeout > 0 {
		timeout += opts.Limits.ArchiveVerifyTimeout
		what = "command timeout plus archive verification budget"
	}
	refs, report := runBoundedFor(ctx, opts, CollectorWorkspaceArchives, timeout, what, func(ctx context.Context, _ *Options) ([]Reference, core.CollectorReport) {
		report := core.CollectorReport{Name: CollectorWorkspaceArchives, Status: core.CollectorRan}
		refs := make([]Reference, 0, len(candidates))
		// The collector's result is dropped whole if it misses its deadline,
		// so stop starting binds at a budget short of it and answer the rest
		// as deferred (still protected). Each scan then binds what it can
		// and a later scan continues, instead of every scan timing out with
		// nothing bound (live 2026-11-04: 155 binds at ~0.6 s against 60 s).
		budgetCtx, cancelBudget := context.WithDeadline(ctx, bindingBudget(ctx, opts.Limits.CommandTimeout))
		defer cancelBudget()
		deferred, verifyDeferred := 0, 0
		// Category archives search every inventory root for dependents; one
		// snapshot walk serves all of them in this collection instead of one
		// bounded walk per item. Explicit rules keep their own walk.
		var categoryDependents *workspacearchive.DependentIndex
		// Overlapping roots list one path more than once. Bind each path
		// once; its reference applies to every occurrence below, so a later
		// deferred duplicate cannot erase an earlier binding.
		// A path counts as protected if any of its occurrences is.
		seen := make(map[string]bool, len(candidates))
		protectedPath := make(map[string]bool, len(candidates))
		for _, item := range candidates {
			protectedPath[item.path] = protectedPath[item.path] || item.protected
		}
		for _, item := range candidates {
			if seen[item.path] {
				continue
			}
			seen[item.path] = true
			item.protected = protectedPath[item.path]
			rule := item.rule
			ref := Reference{Path: item.path, Source: core.SourcePolicy, Protection: core.ProtectDurableEvidence, Signal: "workspace_archive", Detail: "released workspace remains retained"}
			switch {
			case ctx.Err() != nil:
				ref.Detail = "archive observation deadline expired"
			case budgetCtx.Err() != nil && !item.protected:
				deferred++
				ref.Detail = "archive binding deferred: this scan's binding budget is spent; a later scan binds it"
			case item.protected:
				ref.Detail = "existing protection prevents binding or expiring this released workspace"
			case item.kind != core.EntryKindDirectory && item.kind != core.EntryKindFile:
				ref.Detail = "only an ordinary released directory or regular file may expire; symlinks and other types remain protected"
			case !rule.LocalExpiryEnabled:
				ref.Detail = LocalExpiryRefusal(rule, time.Time{}, now)
			case opts.ArchiveBindPaths != nil && !opts.ArchiveBindPaths[item.path]:
				ref.Signal = signalArchiveUnbound
				ref.Detail = "its archive is not bound in this observation"
			default:
				scope := workspacearchive.BindingScope(budgetCtx, *policy, rule, opts.ProcRoot, &categoryDependents)
				// A full verification runs under its own budget, which
				// covers the test seam below too; any other bind under the
				// binding budget.
				bindCtx, cancelBind := budgetCtx, context.CancelFunc(func() {})
				ownBudget := opts.VerifyArchiveContents && opts.Limits.ArchiveVerifyTimeout > 0
				if ownBudget {
					bindCtx, cancelBind = context.WithTimeout(ctx, opts.Limits.ArchiveVerifyTimeout)
				}
				if BeforeWorkspaceArchiveBind != nil {
					BeforeWorkspaceArchiveBind()
				}
				binding, err := workspacearchive.Bind(bindCtx, rule, scope, item.path, opts.VerifyArchiveContents)
				// Deferred only when Bind stopped on this verification's
				// own deadline, and the collector still had time: nothing
				// was found wrong, so the unit stays protected for a later
				// cycle instead of being refused. Any other error, a read
				// error that arrives after the deadline included, refuses.
				budgetSpent := ownBudget && errors.Is(err, context.DeadlineExceeded) &&
					errors.Is(bindCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil
				cancelBind()
				switch {
				case budgetSpent:
					verifyDeferred++
					ref.Signal = signalArchiveVerifyDeferred
					ref.Detail = fmt.Sprintf("%s: budget %s exceeded; retried next cycle", ErrArchiveVerifyDeferred, opts.Limits.ArchiveVerifyTimeout)
				case err != nil:
					ref.Detail = fmt.Sprintf("verified workspace archive does not bind the local tree: %v", err)
				case LocalExpiryRefusal(rule, binding.CreatedAt, now) != "":
					ref.Detail = LocalExpiryRefusal(rule, binding.CreatedAt, now)
				default:
					ref.Protection = ""
					ref.WorkspaceArchive = binding
					ref.Detail = "pinned archive manifest exactly matches the local tree"
					if len(binding.PublishedNameMatches) > 0 {
						ref.Detail += "; " + strings.Join(binding.PublishedNameMatches, "; ")
					}
				}
			}
			refs = append(refs, ref)
		}
		if deferred > 0 {
			report.Detail = fmt.Sprintf("%d archive binding(s) deferred to a later scan by the binding budget", deferred)
		}
		if verifyDeferred > 0 {
			report.Detail = appendDetail(report.Detail, fmt.Sprintf("%d archive verification(s) deferred by limits.archive_verify_timeout", verifyDeferred))
		}
		return refs, report
	})
	byPath := make(map[string]Reference, len(refs))
	for _, ref := range refs {
		byPath[ref.Path] = ref
	}
	for _, item := range candidates {
		ref, ok := byPath[item.path]
		if !ok || report.Status != core.CollectorRan {
			addUnknown(&entries[item.index], core.SourcePolicy, core.ProtectDurableEvidence, "archive_observation", "workspace archive evidence could not be observed completely", now)
			continue
		}
		entries[item.index].WorkspaceArchive = ref.WorkspaceArchive
		if ref.WorkspaceArchive != nil && strings.HasPrefix(item.rule.Owner, config.CategoryOwnerPrefix) {
			// An exact verified category archive is the one authority an
			// archive_only root accepts: lift that protection for this tree.
			entries[item.index].Protections = slices.DeleteFunc(entries[item.index].Protections, func(p core.Protection) bool {
				return p.Kind == core.ProtectArchiveOnlyRoot
			})
		}
		addEvidence(&entries[item.index], core.Evidence{Source: ref.Source, Signal: ref.Signal, Detail: ref.Detail, ObservedAt: now})
		if ref.Protection != "" {
			addProtection(&entries[item.index], core.Protection{Kind: ref.Protection, Source: ref.Source, Blocking: true, Reason: ref.Detail})
		}
		report.Recorded++
	}
	return report
}

// protectedArchivePath is protectedExportPath for a workspace archive rule's
// own path. A category's Gitmoot job log (a regular file directly in a
// gitmoot_job_logs root) is exempt from Gitmoot's home entry alone; every
// other protected path and name pattern still holds it.
func protectedArchivePath(path string, kind core.EntryKind, category bool, policy *config.Policy) bool {
	if !category || kind != core.EntryKindFile || !policy.GitmootJobLog(path) {
		return protectedExportPath(path, policy)
	}
	trimmed := *policy
	trimmed.Protect.Paths = slices.DeleteFunc(slices.Clone(policy.Protect.Paths), func(protected string) bool {
		return protected == policy.Gitmoot.Home
	})
	return protectedExportPath(path, &trimmed)
}

// bindingBudget is when workspace archive binding stops starting new work:
// a fifth of the collector's remaining own time (at least 2 s, at most
// 15 s) before its deadline, so the collector publishes in time. Its own
// time ends own from now, or at ctx's deadline if that is earlier; a full
// verification's budget extends the collector's deadline past it. A bind or
// index walk cut off by it fails, which refuses that tree, never binds it.
func bindingBudget(ctx context.Context, own time.Duration) time.Time {
	deadline := time.Now().Add(own)
	if inherited, ok := ctx.Deadline(); ok && inherited.Before(deadline) {
		deadline = inherited
	}
	remaining := time.Until(deadline)
	margin := min(max(remaining/5, 2*time.Second), 15*time.Second, remaining/2)
	return deadline.Add(-margin)
}

// ErrArchiveVerifyDeferred marks a full archive verification that its own
// budget (limits.archive_verify_timeout) cut short. Nothing was found wrong:
// the unit stays protected, and a later cycle verifies it again.
var ErrArchiveVerifyDeferred = errors.New("archive verification deferred")

// signalArchiveUnbound is the evidence signal of a released workspace whose
// archive the scan was told not to bind. It is unknown, not protected: a scan
// that binds the archive may find that it can expire.
const signalArchiveUnbound = core.UnknownSignalPrefix + "workspace_archive_unbound"

// ArchiveUnbound reports whether entry's scan skipped binding its archive, so
// the scan cannot say whether the workspace may expire.
func ArchiveUnbound(entry core.Entry) bool {
	return slices.ContainsFunc(entry.Evidence, func(evidence core.Evidence) bool {
		return evidence.Signal == signalArchiveUnbound
	})
}

// signalArchiveVerifyDeferred is the evidence signal of such a deferral.
const signalArchiveVerifyDeferred = "workspace_archive_verify_deferred"

// archiveVerifyDeferral is the recorded deferral; it is
// ErrArchiveVerifyDeferred.
type archiveVerifyDeferral string

func (d archiveVerifyDeferral) Error() string { return string(d) }

func (archiveVerifyDeferral) Is(target error) bool { return target == ErrArchiveVerifyDeferred }

// ArchiveVerifyDeferral is the deferral this collection recorded on entry,
// or nil: its full archive verification ran out of its own budget.
func ArchiveVerifyDeferral(entry core.Entry) error {
	for _, evidence := range entry.Evidence {
		if evidence.Signal == signalArchiveVerifyDeferred {
			return archiveVerifyDeferral(evidence.Detail)
		}
	}
	return nil
}

// BeforeWorkspaceArchiveBind is a test seam called before each archive
// bind, so a test can make binding slow. Nil outside tests.
var BeforeWorkspaceArchiveBind func()

// CompanionMarker is the reason of the blocking protection a bound unit's
// companion carries: it moves, restores and expires only with primary.
func CompanionMarker(primary string) string {
	return fmt.Sprintf("companion of released unit %s; it moves only with it", primary)
}

// LocalExpiryRefusal is why rule does not yet let its verified archive,
// created at createdAt, stand in for the local copy at now: local expiry is
// disabled, or the local retention measured from creation has not elapsed.
// "" allows it. Binding and an interrupted expiry's leftover companion both
// apply it, so the current policy decides even for an unchanged archive.
func LocalExpiryRefusal(rule config.WorkspaceArchiveRule, createdAt, now time.Time) string {
	switch {
	case !rule.LocalExpiryEnabled:
		return "local expiry is disabled; the released workspace remains retained"
	case !rule.LocalRetention.Expired(createdAt, now):
		return "the local retention window measured from archive creation has not elapsed"
	}
	return ""
}
