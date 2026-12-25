package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/gitmoot/workspace-janitor/internal/collect"
	"github.com/gitmoot/workspace-janitor/internal/core"
	"github.com/gitmoot/workspace-janitor/internal/output"
	"github.com/gitmoot/workspace-janitor/internal/store"
)

type cycleReport struct {
	ScanID           string `json:"scan_id"`
	Deep             bool   `json:"deep"`
	Quarantine       string `json:"quarantine"`
	QuarantineReport string `json:"quarantine_report,omitempty"`
	// ArtifactQuarantine is the omp_session_artifacts batch quarantine's
	// report, when prevention.auto_quarantine runs it.
	ArtifactQuarantine string                 `json:"artifact_quarantine,omitempty"`
	Expiry             string                 `json:"expiry"`
	DiskAlerts         []diskAlert            `json:"disk_alerts"`
	ExpiryReport       string                 `json:"expiry_report,omitempty"`
	Capacity           *core.CapacitySnapshot `json:"capacity,omitempty"`
	Recovery           *recoveryReport        `json:"recovery,omitempty"`
	CategoryArchives   *categoryArchiveReport `json:"category_archives,omitempty"`
	ScratchCleanup     []scratchRunReport     `json:"scratch_cleanup,omitempty"`
	CacheTrims         []cacheTrimReport      `json:"cache_trims,omitempty"`
	// DockerVolumes reports the dangling Docker volumes and the anonymous
	// ones new within dockerVolumesWindow, when collectors.services is on
	// and collectors.docker_socket is set. It never fails the cycle.
	DockerVolumes *dockerVolumesReport `json:"docker_volumes,omitempty"`
	// Refusals lists the quarantine and expiry items a safety guard
	// declined. They stay where they were (or are recorded for
	// investigation) and do not fail the cycle; failures still do.
	Refusals  []string         `json:"refusals,omitempty"`
	Inventory *inventoryReport `json:"inventory_report"`
	// History is the end-of-cycle scan history trim and guarded VACUUM.
	History *historyMaintenance `json:"history,omitempty"`
}

// runCycle is the one-shot daily timer target. A deep scan subsumes that day's
// metadata scan; watcher scans never mutate and do not advance the deep clock.
func runCycle(ctx context.Context, e *env, args []string) error {
	if len(args) != 0 {
		return &usageError{msg: "cycle takes no arguments"}
	}
	// The watcher's cleanups take the apply lock for minutes at a time. The
	// cycle runs once a day, so it waits for them instead of losing its turn.
	ctx = withApplyLockWait(ctx, cycleApplyLockWait)
	paths, err := e.resolvePaths()
	if err != nil {
		return err
	}
	policy, err := e.loadPolicy(ctx)
	if err != nil {
		return err
	}
	if policy.Prevention.AutoExpire && !policy.Retention.DeleteEnabled {
		return errors.New("prevention.auto_expire requires retention.delete_enabled")
	}
	deep, err := deepScanDue(ctx, paths.DatabaseFile, policy.Prevention.DeepInterval.Duration(), time.Now().UTC())
	if err != nil {
		return err
	}
	deep = deep || policy.Prevention.Recovery.Enabled
	// Category archives (and, with report.release_action archive, released
	// report items) are created before the scan, so the scan, plan and
	// quarantine below see their freshly recorded pins (local_retention none
	// proposes quarantine in this same cycle). Item failures do not stop the
	// cycle; they are reported and returned once the cycle has finished.
	var categories *categoryArchiveReport
	var categoryErr error
	if policy.HasArchiveCategories() {
		categories, categoryErr = cycleCategoryArchives(ctx, e, paths)
		if categoryErr != nil {
			categoryErr = fmt.Errorf("scheduled category archives: %w", categoryErr)
		}
		e.policy = nil
		if policy, err = e.loadPolicy(ctx); err != nil {
			return errors.Join(categoryErr, err)
		}
	}
	// Scratch directories lie outside every inventory root, so their due
	// runs are independent of the scan. Like category failures, scratch
	// failures are reported and returned once the cycle has finished.
	var scratch []scratchRunReport
	if len(policy.ScratchCleanup) != 0 {
		var scratchErr error
		scratch, scratchErr = cycleScratchCleanup(ctx, paths, policy)
		if scratchErr != nil {
			categoryErr = errors.Join(categoryErr, fmt.Errorf("scheduled scratch cleanup: %w", scratchErr))
		}
	}
	// Docker measures every volume to answer, so ask before taking the scan
	// lock that watcher scans wait on.
	var volumes *dockerVolumesReport
	if policy.Collectors.Services && policy.Collectors.DockerSocket != "" {
		report := dockerVolumes(ctx, policy.Collectors.DockerSocket, time.Now().UTC(), dockerVolumesWindow)
		volumes = &report
	}
	// Hold the scan lock from this scan through the quarantine apply, so no
	// watcher scan lands between the plan and the apply's binding check.
	unlockScan, err := lockScan(ctx, paths.StateDir)
	if err != nil {
		return err
	}
	scanLocked := true
	releaseScan := func() {
		if scanLocked {
			scanLocked = false
			unlockScan()
		}
	}
	defer releaseScan()
	quiet := *e
	quiet.stdout = io.Discard
	var scanID string
	if err := runScan(ctx, &quiet, nil, scanOptions{deepSize: deep, noDeepSize: !deep, recordScanID: &scanID}); err != nil {
		return err
	}
	if deep {
		if err := recordCompletedDeepScan(ctx, paths.DatabaseFile, scanID); err != nil {
			return err
		}
	}
	capacity, err := sampleCapacity(ctx, policy, paths, time.Now().UTC(), false)
	if err != nil {
		return err
	}
	alerts, err := reportDiskPressure(ctx, policy, paths, scanID, time.Now().UTC())
	if err != nil {
		return err
	}
	report := cycleReport{ScanID: scanID, Deep: deep, Quarantine: "disabled", Expiry: "disabled", DiskAlerts: alerts}
	report.Capacity = capacity
	report.CategoryArchives = categories
	report.ScratchCleanup = scratch
	report.DockerVolumes = volumes
	reportDB, err := store.OpenExisting(ctx, paths.DatabaseFile)
	if err != nil {
		return err
	}
	err = reportDB.Read(ctx, func(tx *store.Tx) error {
		inventory, err := buildInventoryReport(ctx, tx, policy, time.Now().UTC())
		report.Inventory = &inventory
		return err
	})
	defer reportDB.Close()
	if err != nil {
		return err
	}
	recoveryStarted := time.Now().UTC()
	report.Recovery, report.Capacity, err = runCapacityRecovery(ctx, e, paths, policy, scanID, capacity)
	if report.Recovery != nil {
		err = errors.Join(err, recordRecoveryDecision(ctx, reportDB, report.Recovery, recoveryStarted, err))
		// Include the decision and any provider outcomes even when recovery
		// returns an error before the normal end-of-cycle refresh.
		refreshErr := reportDB.Read(ctx, func(tx *store.Tx) error {
			var err error
			report.Inventory.Activities, err = tx.CapacityActivities(ctx)
			return err
		})
		err = errors.Join(err, refreshErr)
	}
	if err != nil {
		return errors.Join(fmt.Errorf("scheduled capacity recovery: %w", err), categoryErr, writeCycleReport(e.stdout, report))
	}
	var quarantineErr error
	if policy.Prevention.AutoQuarantine {
		report.Quarantine, report.QuarantineReport, _, quarantineErr = autoQuarantine(ctx, e, scanID,
			planOptions{approver: "janitor cycle", note: "prevention.auto_quarantine"})
		if items, ok := onlyRefusals(quarantineErr); ok {
			report.Refusals, quarantineErr = append(report.Refusals, items...), nil
		}
	}
	// Expiry does not depend on the latest scan; the watcher may resume.
	releaseScan()
	// Session artifact batches are moved from their own verified receipts,
	// not from the scan's plan.
	if policy.Prevention.AutoQuarantine && artifactCategories(policy) {
		var moved bytes.Buffer
		applyEnv := *e
		applyEnv.stdout = &moved
		err := runApply(ctx, &applyEnv, nil, applyOptions{quarantine: true, artifacts: true, confirm: true, dryRun: false})
		report.ArtifactQuarantine = strings.TrimSpace(moved.String())
		if err != nil {
			quarantineErr = errors.Join(quarantineErr, fmt.Errorf("scheduled session artifact quarantine: %w", err))
		}
	}
	// Standing trims of live shared build caches. They need no scan: each
	// checks for live users at the moment it runs. A failed trim does not
	// stop expiry; it is reported and fails the cycle at the end.
	var trimErr error
	report.CacheTrims, trimErr = runCacheTrims(ctx, policy, policy.Prevention.CacheTrims, paths.StateDir)
	categoryErr = errors.Join(categoryErr, trimErr)
	if policy.Prevention.AutoExpire {
		// Reuse the interactive path and retain its item-level outcome.
		var expiryOutput bytes.Buffer
		applyEnv := *e
		applyEnv.stdout = &expiryOutput
		err := runApply(ctx, &applyEnv, nil, applyOptions{expire: true, confirm: true, dryRun: false})
		report.Expiry = "checked"
		report.ExpiryReport = strings.TrimSpace(expiryOutput.String())
		if items, ok := onlyRefusals(err); ok {
			report.Refusals = append(report.Refusals, items...)
		} else if err != nil {
			// A failure fails the cycle without discarding what it did.
			return errors.Join(quarantineErr, categoryErr, fmt.Errorf("scheduled expiry: %w; %s", err, report.ExpiryReport), writeCycleReport(e.stdout, report))
		}
	}
	if quarantineErr != nil {
		return errors.Join(quarantineErr, categoryErr, writeCycleReport(e.stdout, report))
	}
	if policy.Prevention.Recovery.Enabled && policy.Prevention.AutoExpire {
		report.Capacity, err = sampleCapacity(ctx, policy, paths, time.Now().UTC(), true)
		if err != nil {
			return errors.Join(err, writeCycleReport(e.stdout, report))
		}
		report.Recovery.After = report.Capacity
		if capacityRecovered(report.Capacity) {
			report.Recovery.Stopped = "target_recovered"
		}
	}
	// The daily advisory accepts only a cycle that completed its scan and
	// enabled post-scan actions. Watcher/standalone scans cannot trigger it.
	db, err := store.OpenExisting(ctx, paths.DatabaseFile)
	if err != nil {
		return err
	}
	err = db.Write(ctx, func(tx *store.Tx) error {
		return tx.RecordCompletedCycle(ctx, scanID, time.Now().UTC())
	})
	if err == nil {
		err = db.Read(ctx, func(tx *store.Tx) error {
			var err error
			report.Inventory.Activities, err = tx.CapacityActivities(ctx)
			return err
		})
	}
	if err == nil {
		var historyErr error
		report.History, historyErr = maintainHistory(ctx, db, paths, policy)
		if historyErr != nil {
			categoryErr = errors.Join(categoryErr, fmt.Errorf("scheduled history maintenance: %w", historyErr))
		}
	}
	closeErr := db.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if categoryErr != nil {
		return errors.Join(categoryErr, writeCycleReport(e.stdout, report))
	}
	return writeCycleReport(e.stdout, report)
}

func writeCycleReport(out io.Writer, report cycleReport) error {
	data, err := json.Marshal(report)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, string(data))
	return err
}

// autoQuarantine plans scanID from rules alone, approves its quarantine
// actions (only those approval.quarantineCacheRules decided, when set) under
// approval's approver and note, and moves them. Apply still revalidates
// every target against a fresh observation before moving it, so anything
// that became referenced, dirty, or changed since the scan stays where it
// is. It returns the outcome, the apply report and the plan ID.
func autoQuarantine(ctx context.Context, e *env, scanID string, approval planOptions) (string, string, string, error) {
	planEnv := *e
	var planned bytes.Buffer
	planEnv.stdout = &planned
	opts := *e.opts
	opts.format = string(output.FormatJSON)
	planEnv.opts = &opts
	approval.scanID, approval.noJev, approval.approveQuarantine = scanID, true, true
	if err := runPlan(ctx, &planEnv, nil, approval); err != nil {
		return "failed", "", "", fmt.Errorf("scheduled quarantine plan: %w", err)
	}
	var result struct {
		Data planReport `json:"data"`
	}
	if err := json.Unmarshal(planned.Bytes(), &result); err != nil {
		return "failed", "", "", fmt.Errorf("scheduled quarantine plan output: %w", err)
	}
	planID := result.Data.Plan.ID
	var skipped string
	if len(result.Data.Skipped) > 0 {
		data, err := json.Marshal(result.Data.Skipped)
		if err != nil {
			return "failed", "", planID, err
		}
		skipped = "skipped active receipts: " + string(data)
	}
	if len(result.Data.Approvals) == 0 {
		return "none", skipped, planID, nil
	}
	var applied bytes.Buffer
	applyEnv := *e
	applyEnv.stdout = &applied
	err := runApply(ctx, &applyEnv, nil, applyOptions{planID: planID, quarantine: true, confirm: true, dryRun: false})
	out := strings.TrimSpace(applied.String())
	if skipped != "" {
		out = skipped + "\n" + out
	}
	if err != nil {
		return "applied", out, planID, fmt.Errorf("scheduled quarantine: %w; %s", err, out)
	}
	return "applied", out, planID, nil
}

func deepScanDue(ctx context.Context, database string, interval time.Duration, now time.Time) (bool, error) {
	db, err := store.OpenExisting(ctx, database)
	if errors.Is(err, store.ErrNotInitialized) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	defer db.Close()
	var last time.Time
	err = db.Read(ctx, func(tx *store.Tx) error {
		var err error
		last, err = tx.LastDeepScan(ctx)
		return err
	})
	if err != nil {
		return false, err
	}
	return last.IsZero() || !last.Add(interval).After(now), nil
}

func recordCompletedDeepScan(ctx context.Context, database, scanID string) error {
	db, err := store.OpenExisting(ctx, database)
	if err != nil {
		return err
	}
	defer db.Close()
	return db.Write(ctx, func(tx *store.Tx) error {
		scan, err := tx.Scan(ctx, scanID)
		if err != nil {
			return err
		}
		if scan.FinishedAt == nil {
			return nil
		}
		for _, report := range scan.Collectors {
			if report.Name == collect.CollectorDeepSize && report.Status == core.CollectorRan {
				return tx.RecordDeepScan(ctx, *scan.FinishedAt)
			}
		}
		return nil
	})
}
