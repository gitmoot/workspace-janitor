package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"

	"github.com/gitmoot/workspace-janitor/internal/action"
	"github.com/gitmoot/workspace-janitor/internal/collect"
	"github.com/gitmoot/workspace-janitor/internal/config"
	"github.com/gitmoot/workspace-janitor/internal/core"
	"github.com/gitmoot/workspace-janitor/internal/output"
	"github.com/gitmoot/workspace-janitor/internal/plan"
	"github.com/gitmoot/workspace-janitor/internal/store"
	"github.com/google/uuid"
)

type applyOptions struct {
	planID, cleanupID, actionID                string
	quarantine, expire, prune, dryRun, confirm bool
	// artifacts selects, with quarantine, the verified
	// omp_session_artifacts batches instead of an approved plan.
	artifacts       bool
	pruneLimitBytes uint64
	pruneResult     *pruneReport
}

type officialCommandHint struct {
	Path    string   `json:"path"`
	Argv    []string `json:"argv"`
	Timeout string   `json:"timeout"`
	Note    string   `json:"note"`
}

type cleanupReport struct {
	ID            string                  `json:"cleanup_id,omitempty"`
	Mode          string                  `json:"mode"`
	DryRun        bool                    `json:"dry_run"`
	Items         []core.CleanupItem      `json:"items"`
	Official      []officialCommandHint   `json:"official_commands,omitempty"`
	Estimate      *action.ReclaimEstimate `json:"expected_reclaim,omitempty"`
	EstimateError string                  `json:"estimate_unavailable,omitempty"`
	// Errors lists items that failed: an I/O, store or verification error.
	Errors []string `json:"errors"`
	// Refused lists items a safety guard declined (action.Refusal). They
	// stay where they were, or are recorded for investigation.
	Refused []string `json:"refused,omitempty"`
	// Deferred lists items whose archive verification ran out of
	// limits.archive_verify_timeout. They are left as they were, still
	// protected, and retried by a later run; they are not refusals.
	Deferred []string               `json:"deferred,omitempty"`
	Activity *core.CapacityActivity `json:"activity,omitempty"`
	// ArchivedDue lists the expiry items that are due only because of
	// retention.archived: the retention their receipt recorded still holds
	// them. Being due is never deletion authority on its own.
	ArchivedDue []archivedRetentionDue `json:"archived_retention_due,omitempty"`
	// Tidy summarizes the bounded pass that removes leftover receipt
	// directories of rows already committed as deleted. Failures here are
	// reported as warnings and never fail expiry.
	Tidy *action.TidyReport `json:"tidy,omitempty"`
}

// record files err for the item at path: a deferred archive verification
// under Deferred, a safety refusal under Refused, anything else under Errors.
func (r *cleanupReport) record(path string, err error) {
	line := fmt.Sprintf("%s: %v", path, err)
	switch {
	case errors.Is(err, collect.ErrArchiveVerifyDeferred):
		r.Deferred = append(r.Deferred, line+"; retried next cycle")
	case action.IsRefusal(err):
		r.Refused = append(r.Refused, line)
	default:
		r.Errors = append(r.Errors, line)
	}
}

// outcome is the error an apply or expiry returns for its items: any
// failure first; otherwise, when a guard refused an item, refusedItems.
// failed names the failure for the mode.
func (r *cleanupReport) outcome(failed string) error {
	if len(r.Errors) != 0 {
		return fmt.Errorf("%d %s", len(r.Errors), failed)
	}
	if len(r.Refused) != 0 {
		return &refusedItems{Items: r.Refused}
	}
	return nil
}

// operationError summarizes the problems of a confirmed run for its
// capacity activity record, or nil.
func (r *cleanupReport) operationError(noun string) error {
	problems := append(append([]string(nil), r.Errors...), r.Refused...)
	if len(problems) == 0 {
		return nil
	}
	return fmt.Errorf("%d %s; first: %s", len(problems), noun, problems[0])
}

// refusedItems is an apply or expiry whose only problems were safety
// refusals: nothing failed, and each refused item stayed where it was or was
// recorded for investigation. An interactive apply still exits non-zero on
// it; the scheduled cycle reports the items and succeeds.
type refusedItems struct {
	Items []string
}

func (r *refusedItems) Error() string {
	return fmt.Sprintf("%d item(s) refused by a safety guard; first: %s", len(r.Items), r.Items[0])
}

// onlyRefusals returns the refused items when err is a refusedItems, the
// outcome of a run in which nothing failed.
func onlyRefusals(err error) ([]string, bool) {
	var refused *refusedItems
	if errors.As(err, &refused) {
		return refused.Items, true
	}
	return nil, false
}

// archivedRetentionDue is one receipt that retention.archived made due.
type archivedRetentionDue struct {
	CleanupID string         `json:"cleanup_id"`
	ActionID  string         `json:"action_id"`
	Source    string         `json:"source"`
	Retention core.Retention `json:"retention"`
	Recorded  core.Retention `json:"recorded_retention"`
}

func archivedDue(engine *action.Engine, item core.CleanupItem) archivedRetentionDue {
	return archivedRetentionDue{CleanupID: item.CleanupID, ActionID: item.ActionID, Source: item.Source,
		Retention: engine.Retention(item), Recorded: item.Action.Retention}
}

func cleanupEngine(e *env, db *store.Store, paths config.Paths, policy config.Policy) *action.Engine {
	return &action.Engine{
		DB: db, QuarantineDir: policy.Retention.QuarantineDir, ArchivedRetention: policy.Retention.Archived,
		Policy: enginePolicy(paths, policy),
		Collect: collect.Options{
			Limits: collectLimits(policy, scanOptions{}), Git: true, Processes: true, Services: true,
			WorktreePolicy: &policy,
			GitmootHome:    policy.Gitmoot.Home, GitmootDatabase: policy.Gitmoot.Database,
			ProcRoot: policy.Collectors.ProcRoot, ProjectMarkers: policy.Classification.ProjectMarkers,
			ServiceSources: serviceSources(policy), AgentSources: e.agentSources, Herdr: policy.Collectors.Herdr,
		},
	}
}

func runApply(ctx context.Context, e *env, args []string, opts applyOptions) error {
	if len(args) != 0 {
		return &usageError{msg: "apply takes no arguments"}
	}
	modes := 0
	for _, selected := range []bool{opts.quarantine, opts.expire, opts.prune} {
		if selected {
			modes++
		}
	}
	if modes != 1 {
		return &usageError{msg: "choose exactly one of --quarantine, --expire or --prune"}
	}
	if !opts.dryRun && !opts.confirm {
		return &usageError{msg: "--confirm is required with --dry-run=false"}
	}
	if opts.prune && opts.actionID == "" {
		return &usageError{msg: "--prune requires --action"}
	}
	if opts.expire && (opts.planID != "" || opts.actionID != "") {
		return &usageError{msg: "--plan and --action do not apply to expiry"}
	}
	if !opts.expire && opts.cleanupID != "" {
		return &usageError{msg: "--cleanup applies only to expiry"}
	}
	if opts.artifacts && (!opts.quarantine || opts.planID != "" || opts.actionID != "") {
		return &usageError{msg: "--artifacts applies only to --quarantine and takes no --plan or --action"}
	}
	format, err := e.format()
	if err != nil {
		return err
	}
	paths, err := e.resolvePaths()
	if err != nil {
		return err
	}
	policy, err := e.loadPolicy(ctx)
	if err != nil {
		return err
	}
	if !opts.dryRun {
		unlock, err := lockApply(ctx, paths.StateDir)
		if err != nil {
			return err
		}
		defer unlock()
	}
	db, err := store.OpenExisting(ctx, paths.DatabaseFile)
	if err != nil {
		return err
	}
	defer db.Close()
	engine := cleanupEngine(e, db, paths, policy)
	if opts.expire {
		return runExpiry(ctx, e.stdout, format, engine, policy, opts)
	}
	if opts.artifacts {
		report, err := quarantineArtifacts(ctx, engine, policy, opts.dryRun)
		return errors.Join(err, writeArtifactQuarantine(e.stdout, format, report))
	}

	var stored core.Plan
	var entries []core.Entry
	var approvals []core.Approval
	err = db.Read(ctx, func(tx *store.Tx) error {
		var err error
		if opts.planID == "" {
			stored, err = tx.LatestPlan(ctx, "")
		} else {
			stored, err = tx.Plan(ctx, opts.planID)
		}
		if err != nil {
			return err
		}
		current, err := tx.LatestScan(ctx, core.ScanCompleted)
		if err != nil {
			return err
		}
		entries, err = tx.Entries(ctx, current.ID)
		if err != nil {
			return err
		}
		if err = plan.VerifyBinding(stored, current.ID, entries, policy); err != nil {
			return fmt.Errorf("%w; no cleanup performed: rebuild and approve a plan from the current scan; scheduled cleanup should use cycle, which holds the scan lock through apply", err)
		}
		approvals, err = tx.Approvals(ctx, stored.ID)
		return err
	})
	if err != nil {
		return err
	}
	approved := make(map[string]bool, len(approvals))
	for _, approval := range approvals {
		approved[approval.ActionID] = true
	}
	byPath := make(map[string]core.Entry, len(entries))
	for _, entry := range entries {
		byPath[entry.Path] = entry
	}
	selected := make([]core.Action, 0)
	for _, act := range stored.Actions {
		if opts.actionID != "" && act.ID != opts.actionID {
			continue
		}
		if approved[act.ID] && act.Kind.Mutating() {
			if act.Kind == core.ActionRelocate {
				return fmt.Errorf("approved relocate action %s targets %s; --quarantine cannot honor a relocation destination", act.ID, act.Destination)
			}
			if act.Kind != core.ActionQuarantine && act.Kind != core.ActionDeleteCandidate {
				return fmt.Errorf("unsupported approved action %s: %s", act.ID, act.Kind)
			}
			selected = append(selected, act)
		}
	}
	if len(selected) == 0 {
		return errors.New("no approved mutating actions in stored plan")
	}
	for i, a := range selected {
		if _, ok := byPath[a.Path]; !ok {
			return fmt.Errorf("approved action %s has no current inventory entry", a.ID)
		}
		for _, b := range selected[i+1:] {
			if pathContains(a.Path, b.Path) || pathContains(b.Path, a.Path) {
				return fmt.Errorf("approved actions overlap: %s and %s", a.Path, b.Path)
			}
		}
	}
	if opts.prune {
		if len(selected) != 1 {
			return fmt.Errorf("official prune requires one approved cache action")
		}
		return runOfficialPrune(ctx, e, format, paths.StateDir, policy, engine, selected[0], byPath[selected[0].Path], opts)
	}
	report := cleanupReport{Mode: "quarantine", DryRun: opts.dryRun, Items: []core.CleanupItem{}, Errors: []string{}}
	for _, selectedAction := range selected {
		if adapter, ok := plan.DescribeAdapter(byPath[selectedAction.Path], policy); ok && len(adapter.OfficialCommand) > 0 {
			report.Official = append(report.Official, officialCommandHint{
				Path: selectedAction.Path, Argv: adapter.OfficialCommand,
				Timeout: policy.Limits.CommandTimeout.String(),
				Note:    "advisory only; never executed by janitor; run only for an exclusively owned, idle cache under an external timeout",
			})
		}
	}
	prior, err := engine.Items(ctx, "")
	if err != nil {
		return err
	}
	// Each action resumes from its own active receipt; the store allows at
	// most one per source. Its batch is normally the plan's only one, but an
	// action whose receipt there was closed without moving (a deferred
	// archive verification, a restored prepared receipt) is retried under a
	// fresh cleanup id: a receipt's id is (cleanup id, action id), the action
	// id is the plan's, and a closed receipt stays closed. Its siblings keep
	// their batch and are replayed from it.
	byAction := make(map[string]core.CleanupItem)
	journaled := make(map[[2]string]bool)
	for _, item := range prior {
		if item.PlanID != stored.ID {
			continue
		}
		journaled[[2]string{item.CleanupID, item.ActionID}] = true
		if item.State == core.CleanupRestored || item.State == core.CleanupDeleted || item.State == core.CleanupSuperseded {
			continue
		}
		if other, ok := byAction[item.ActionID]; ok {
			return fmt.Errorf("plan action %s has active receipts in %s and %s; investigate before continuing", item.ActionID, other.CleanupID, item.CleanupID)
		}
		if report.ID == "" {
			report.ID = item.CleanupID
		}
		byAction[item.ActionID] = item
	}
	if report.ID == "" {
		report.ID = "cleanup-" + uuid.NewString()
	}
	retryID := ""
	var monitor *activityMonitor
	if !opts.dryRun {
		monitor, err = startCapacityActivity(ctx, db, "quarantine", report.ID, "", "", policy.Retention.QuarantineDir, activityVolume)
		if err != nil {
			return err
		}
		report.Activity = &monitor.activity
	}
	for _, a := range selected {
		item, exists := byAction[a.ID]
		if !exists {
			cleanupID := report.ID
			if journaled[[2]string{cleanupID, a.ID}] {
				if retryID == "" {
					retryID = "cleanup-" + uuid.NewString()
				}
				cleanupID = retryID
			}
			item = core.CleanupItem{CleanupID: cleanupID, PlanID: stored.ID, ActionID: a.ID, Source: a.Path, Entry: byPath[a.Path], Action: a,
				Destination: filepath.Join(policy.Retention.QuarantineDir, cleanupID, a.ID, "item"), State: core.CleanupPrepared}
		}
		if opts.dryRun {
			report.Items = append(report.Items, item)
			continue
		}
		monitor.activity.Attempted++
		if !exists {
			item, err = engine.Prepare(ctx, item)
			if err != nil {
				report.record(a.Path, err)
				continue
			}
		}
		item, err = engine.Reconcile(ctx, item)
		if err == nil && item.State == core.CleanupPrepared {
			item, err = engine.Quarantine(ctx, item)
			if err == nil {
				monitor.activity.Completed++
			}
		} else if err == nil && item.State == core.CleanupQuarantined {
			monitor.activity.Replayed++
		}
		if errors.Is(err, collect.ErrArchiveVerifyDeferred) {
			report.record(a.Path, err)
			report.Items = append(report.Items, item)
			continue
		}
		if err == nil && item.State != core.CleanupQuarantined {
			err = fmt.Errorf("cleanup remains %s; inspect receipt %s before retrying", item.State, item.CleanupID)
		}
		if err != nil {
			report.record(a.Path, err)
		}
		report.Items = append(report.Items, item)
	}
	if opts.dryRun {
		candidates := make([]core.Entry, 0, len(report.Items))
		for _, item := range report.Items {
			if item.State == core.CleanupPrepared {
				candidates = append(candidates, item.Entry)
			}
		}
		addReclaimEstimate(ctx, &report, candidates, policy)
	}
	var activityErr error
	if monitor != nil {
		activityErr = monitor.record(ctx, report.operationError("cleanup refusals"))
	}
	if err := writeCleanup(e.stdout, format, report); err != nil {
		return err
	}
	if activityErr != nil {
		return activityErr
	}
	return report.outcome("cleanup action(s) need investigation")
}

func runRestore(ctx context.Context, e *env, args []string, confirm bool) error {
	if len(args) < 1 || !strings.HasPrefix(args[0], "cleanup-") {
		return &usageError{msg: "restore requires one cleanup id, optionally followed by original paths of its items"}
	}
	only := make(map[string]bool, len(args)-1)
	for _, path := range args[1:] {
		only[path] = true
	}
	format, err := e.format()
	if err != nil {
		return err
	}
	paths, err := e.resolvePaths()
	if err != nil {
		return err
	}
	policy, err := e.loadPolicy(ctx)
	if err != nil {
		return err
	}
	if confirm {
		unlock, err := lockRestore(ctx, paths.StateDir)
		if err != nil {
			return err
		}
		defer unlock()
	}
	db, err := store.OpenExisting(ctx, paths.DatabaseFile)
	if err != nil {
		return err
	}
	defer db.Close()
	engine := cleanupEngine(e, db, paths, policy)
	items, err := engine.Items(ctx, args[0])
	if err != nil {
		return err
	}
	if len(items) == 0 {
		return fmt.Errorf("no receipt %s", args[0])
	}
	if len(only) != 0 {
		items = slices.DeleteFunc(items, func(item core.CleanupItem) bool { return !only[item.Source] })
		if len(items) != len(only) {
			return fmt.Errorf("receipt %s holds %d of the %d named paths", args[0], len(items), len(only))
		}
	}
	report := cleanupReport{ID: args[0], Mode: "restore", DryRun: !confirm, Items: []core.CleanupItem{}, Errors: []string{}}
	for _, item := range items {
		if confirm && (item.State == core.CleanupQuarantined || item.State == core.CleanupPrepared || item.State == core.CleanupInvestigate) {
			item, err = engine.Restore(ctx, item)
			if err != nil {
				report.Errors = append(report.Errors, fmt.Sprintf("%s: %v", item.Source, err))
			}
		}
		report.Items = append(report.Items, item)
	}
	if err := writeCleanup(e.stdout, format, report); err != nil {
		return err
	}
	if len(report.Errors) != 0 {
		return fmt.Errorf("%d restore action(s) refused", len(report.Errors))
	}
	return nil
}

func runExpiry(ctx context.Context, out io.Writer, format output.Format, engine *action.Engine, policy config.Policy, opts applyOptions) error {
	if !opts.dryRun && !policy.Retention.DeleteEnabled {
		return errors.New("deletion is disabled by policy; set retention.delete_enabled and confirm in a separate expiry invocation")
	}
	items, err := engine.Items(ctx, opts.cleanupID)
	if err != nil {
		return err
	}
	if opts.cleanupID != "" && len(items) == 0 {
		return fmt.Errorf("no receipt %s", opts.cleanupID)
	}
	engine.Artifacts = newArtifactExpiry(engine.DB, policy, items)
	report := cleanupReport{ID: opts.cleanupID, Mode: "expiry", DryRun: opts.dryRun, Items: []core.CleanupItem{}, Errors: []string{}}
	eligible := make([]core.Entry, 0)
	var monitor *activityMonitor
	if !opts.dryRun {
		monitor, err = startCapacityActivity(ctx, engine.DB, "expiry", opts.cleanupID, "", "", policy.Retention.QuarantineDir, activityVolume)
		if err != nil {
			return err
		}
		report.Activity = &monitor.activity
		for _, item := range items {
			if item.State == core.CleanupQuarantined && engine.Due(item) {
				entry := item.Entry
				entry.Path = item.Destination
				eligible = append(eligible, entry)
			}
		}
		addReclaimEstimate(ctx, &report, eligible, policy)
		if report.Estimate != nil {
			monitor.activity.EstimatedReclaimBytes = &report.Estimate.Bytes
		}
		if report.EstimateError != "" {
			monitor.activity.MeasurementError = report.EstimateError
		}
	}
	for _, item := range items {
		if item.State == core.CleanupInvestigate {
			if opts.dryRun {
				if engine.DueByArchivedRetention(item) {
					report.ArchivedDue = append(report.ArchivedDue, archivedDue(engine, item))
				}
				// Mirror the confirmed path: Reconcile's guard, then retention.
				err = engine.RetryPreview(ctx, item)
				if err != nil {
					report.record(item.Source, err)
				}
				report.Items = append(report.Items, item)
				continue
			}
			item, err = engine.Reconcile(ctx, item)
			if err != nil {
				report.record(item.Source, err)
				report.Items = append(report.Items, item)
				continue
			}
		}
		if item.State != core.CleanupQuarantined {
			if monitor != nil && opts.cleanupID != "" && (item.State == core.CleanupDeleted || item.State == core.CleanupSuperseded) {
				monitor.activity.Replayed++
			}
			continue
		}
		if !engine.Due(item) {
			report.Items = append(report.Items, item)
			continue
		}
		if engine.DueByArchivedRetention(item) {
			report.ArchivedDue = append(report.ArchivedDue, archivedDue(engine, item))
		}
		if opts.dryRun {
			err = engine.ExpiryPreview(ctx, item)
		} else {
			monitor.activity.Attempted++
			item, err = engine.Delete(ctx, item)
			if err == nil && (item.State == core.CleanupDeleted || item.State == core.CleanupSuperseded) {
				monitor.activity.Completed++
			}
		}
		if err != nil {
			report.record(item.Source, err)
		}
		if opts.dryRun && err == nil {
			entry := item.Entry
			entry.Path = item.Destination
			eligible = append(eligible, entry)
		}
		report.Items = append(report.Items, item)
	}
	if opts.dryRun {
		addReclaimEstimate(ctx, &report, eligible, policy)
	} else {
		tidy := engine.TidyDeletedReceipts(ctx, opts.cleanupID, action.DefaultTidyLimit)
		if tidy.Any() {
			report.Tidy = &tidy
		}
	}
	var activityErr error
	if monitor != nil {
		activityErr = monitor.record(ctx, report.operationError("expiry refusals"))
	}
	if err := writeCleanup(out, format, report); err != nil {
		return err
	}
	if activityErr != nil {
		return activityErr
	}
	return report.outcome("expired item(s) failed")
}

func pathContains(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	return err == nil && rel != ".." && rel != "." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func addReclaimEstimate(ctx context.Context, report *cleanupReport, entries []core.Entry, policy config.Policy) {
	if len(entries) == 0 {
		return
	}
	estimate, err := action.EstimateReclaim(ctx, entries, policy.Limits.DeepSizeMaxEntries, collect.NewNoEntry(policy.Protect.NeverEnter))
	if err != nil {
		report.EstimateError = err.Error()
		return
	}
	report.Estimate = &estimate
}

func writeCleanup(out io.Writer, format output.Format, report cleanupReport) error {
	if format == output.FormatJSON {
		return output.WriteJSON(out, report.Mode, report)
	}
	if _, err := fmt.Fprintf(out, "cleanup: %s\nmode: %s\ndry run: %t\n", report.ID, report.Mode, report.DryRun); err != nil {
		return err
	}
	for _, hint := range report.Official {
		if _, err := fmt.Fprintf(out, "  official maintenance (not executed): %q; max runtime if run: %s; %s\n", hint.Argv, hint.Timeout, hint.Note); err != nil {
			return err
		}
	}
	archived := make(map[[2]string]archivedRetentionDue, len(report.ArchivedDue))
	for _, due := range report.ArchivedDue {
		archived[[2]string{due.CleanupID, due.ActionID}] = due
	}
	for _, item := range report.Items {
		note := ""
		if due, ok := archived[[2]string{item.CleanupID, item.ActionID}]; ok {
			note = fmt.Sprintf(" due by retention.archived %s (recorded %s)", due.Retention, due.Recorded)
		}
		if _, err := fmt.Fprintf(out, "  %s %s -> %s (%s)%s\n", item.ActionID, item.Source, item.Destination, item.State, note); err != nil {
			return err
		}
	}
	if len(report.ArchivedDue) != 0 {
		if _, err := fmt.Fprintf(out, "  due by retention.archived: %d archive-backed item(s)\n", len(report.ArchivedDue)); err != nil {
			return err
		}
	}
	for _, reason := range report.Refused {
		if _, err := fmt.Fprintf(out, "  refused: %s\n", reason); err != nil {
			return err
		}
	}
	for _, reason := range report.Errors {
		if _, err := fmt.Fprintf(out, "  failed: %s\n", reason); err != nil {
			return err
		}
	}
	for _, reason := range report.Deferred {
		if _, err := fmt.Fprintf(out, "  deferred: %s\n", reason); err != nil {
			return err
		}
	}
	if report.Tidy != nil {
		extra := ""
		if report.Tidy.Failed != 0 {
			extra += fmt.Sprintf(", %d skipped", report.Tidy.Failed)
		}
		if report.Tidy.More {
			extra += "; more remain for next cycle"
		}
		if _, err := fmt.Fprintf(out, "  tidied deleted receipts: %d receipt(s), %d empty batch(es)%s\n",
			report.Tidy.Removed, report.Tidy.RemovedBatches, extra); err != nil {
			return err
		}
		for _, warn := range report.Tidy.Warnings {
			if _, err := fmt.Fprintf(out, "  tidy warning: %s\n", warn); err != nil {
				return err
			}
		}
	}
	if report.Estimate != nil {
		if _, err := fmt.Fprintf(out, "  expected reclaim after deletion: %d allocated byte(s) (%d externally hardlinked inode(s) excluded; conditional on safety revalidation)\n", report.Estimate.Bytes, report.Estimate.SharedInodes); err != nil {
			return err
		}
	} else if report.EstimateError != "" {
		if _, err := fmt.Fprintf(out, "  reclaim estimate unavailable: %s\n", report.EstimateError); err != nil {
			return err
		}
	}
	return nil
}
