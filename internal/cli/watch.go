package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"syscall"
	"time"

	"github.com/gitmoot/workspace-janitor/internal/collect"
	"github.com/gitmoot/workspace-janitor/internal/config"
	"github.com/gitmoot/workspace-janitor/internal/core"
	"github.com/gitmoot/workspace-janitor/internal/noentry"
	"github.com/gitmoot/workspace-janitor/internal/plan"
	"github.com/gitmoot/workspace-janitor/internal/store"
)

// In-place changes in known protected directories do not change the top-level
// inventory. Reconcile them hourly so reference evidence never stays stale
// indefinitely, without persisting a scan for each operational state write.
const watchChurnInterval = time.Hour

// watchChangeGap is the minimum time between full reconciliation scans that
// ordinary changes and settle revisits trigger. Changes and revisits inside
// the gap are coalesced into one scan when it ends. A full scan of every
// root costs ~25 CPU-seconds on the live host; one path rewritten every ~30 s
// made the watcher use 0.7 of a core (live 2026-11-05). By 2026-12-06 a scan
// cost ~60 CPU-seconds, and a 5-minute gap plus a settle scan two seconds
// after each change scan ran ~14.5 scans an hour: a quarter of a core on an
// overloaded host. The watcher never acts on its scans, and the daily cycle
// does its own full scan, so a fresher inventory buys nothing a quarter
// hour's delay loses.
var watchChangeGap = 15 * time.Minute

// watchSettleDelay is how long a newly seen directory settles before its
// revisit, when the gap is shorter.
const watchSettleDelay = 2 * time.Second

// watchReport describes a persisted inventory reconciliation or a deferred
// incomplete observation. It never authorizes a filesystem action.
type watchReport struct {
	Reason          string                 `json:"reason"`
	ScanID          string                 `json:"scan_id"`
	Paths           []watchGuidance        `json:"paths"`
	Reconciled      bool                   `json:"reconciled"`
	Incomplete      bool                   `json:"incomplete"`
	DeferredEvents  uint64                 `json:"deferred_events,omitempty"`
	NextReconcileAt *time.Time             `json:"next_reconcile_at,omitempty"`
	DiskAlerts      []diskAlert            `json:"disk_alerts,omitempty"`
	Capacity        *core.CapacitySnapshot `json:"capacity,omitempty"`
	CacheTrims      []cacheTrimReport      `json:"cache_trims,omitempty"`
	ScratchCleanup  []scratchRunReport     `json:"scratch_cleanup,omitempty"`
	LowDisk         *lowDiskReport         `json:"low_disk,omitempty"`
	Notify          *capacityNotifyReport  `json:"notify,omitempty"`
	// UnwatchedRoots lists configured roots the watcher could not arm when
	// this scan ran; it does not see their changes until they come back.
	UnwatchedRoots []skippedRoot `json:"unwatched_roots,omitempty"`
	Error          string        `json:"error,omitempty"`
}

// skippedRoot is a configured root the watcher could not arm, and why.
type skippedRoot struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
	// cause is the stable state behind Reason, which is only diagnostic:
	// a change of cause makes the watcher rescan.
	cause string
}

// errNotDirectory marks a root path that exists but is not a directory: a
// file or a symlink.
var errNotDirectory = errors.New("not a directory")

// rootStateError reports whether err comes from the state of a root itself:
// missing, replaced by a file or symlink, or unreadable. An owner may cause
// any of these at any time, and the root may come back. Host faults such as
// an exhausted inotify watch limit, ENOMEM or EIO are not root state.
func rootStateError(err error) bool { return rootState(err) != "" }

// rootState is the stable cause of a root-state error, or "" for any other
// error. The watcher compares it, never the diagnostic text, to decide
// whether a skipped root changed.
func rootState(err error) string {
	for _, state := range []struct {
		err   error
		cause string
	}{{fs.ErrNotExist, "missing"}, {errNotDirectory, "not a directory"}, {syscall.ENOTDIR, "not a directory"},
		{syscall.EACCES, "denied"}, {syscall.ELOOP, "loop"}} {
		if errors.Is(err, state.err) {
			return state.cause
		}
	}
	return ""
}

type watchGuidance struct {
	Path              string             `json:"path"`
	Class             core.ArtifactClass `json:"class,omitempty"`
	ObservedAbsent    bool               `json:"observed_absent,omitempty"`
	New               bool               `json:"new,omitempty"`
	Unknown           bool               `json:"unknown,omitempty"`
	CanonicalLocation string             `json:"canonical_location,omitempty"`
}

func runWatch(ctx context.Context, e *env, args []string) error {
	if len(args) != 0 {
		return &usageError{msg: "watch takes no arguments"}
	}
	paths, err := e.resolvePaths()
	if err != nil {
		return err
	}
	policy, err := e.loadPolicy(ctx)
	if err != nil {
		return err
	}
	if len(policy.Roots) == 0 {
		return errors.New("watch requires at least one configured root")
	}
	roots := make([]string, 0, len(policy.Roots))
	seen := make(map[string]bool, len(policy.Roots))
	noEntry := policy.Protect.Guard()
	for _, root := range policy.Roots {
		if noEntry.Leads(root.Path) {
			fmt.Fprintf(e.stderr, "janitor: watch root %s not watched: %s\n", root.Path, noentry.Reason)
			continue
		}
		if !seen[root.Path] {
			roots = append(roots, root.Path)
			seen[root.Path] = true
		}
	}
	return watchLoop(ctx, e, paths, policy, func() (eventWatcher, error) {
		watcher, err := openTopWatcher(roots)
		if err != nil {
			return nil, err
		}
		for _, root := range watcher.unwatched() {
			fmt.Fprintf(e.stderr, "janitor: watch root %s not watched (%s); scans still cover it\n", root.Path, root.Reason)
		}
		return watcher, nil
	}, watchChurnInterval)
}

// watchEvent is one top-level change in a watched root.
type watchEvent struct {
	Root     string
	Name     string
	Overflow bool
	// Rescan requests a full reconciliation without reopening the watcher:
	// a root came back, was rebound or became scannable, any watch it has
	// already armed.
	Rescan bool
	// Rebound lists the roots whose watch ended or went stale before this
	// rescan. Their queued names were dropped, so the rescan reconciles
	// each of them whole.
	Rebound []string
}

type eventWatcher interface {
	next(context.Context) (watchEvent, error)
	close() error
	// unwatched lists the configured roots this watcher could not arm.
	unwatched() []skippedRoot
	// armed maps each root this watcher armed to the directory it armed.
	armed() map[string]os.FileInfo
	// takeRebound returns, and forgets, the roots this watcher found
	// rebound but has not yet reported in a Rescan.
	takeRebound() []string
	// drain returns events already buffered or queued in this watcher
	// without waiting for new ones, bounded for overflow recovery.
	drain() []watchEvent
}

func watchLoop(ctx context.Context, e *env, paths config.Paths, policy config.Policy,
	open func() (eventWatcher, error), churnInterval time.Duration) (err error) {
	// A stop request (SIGTERM) cancels whatever reconcile or sample is in
	// flight. That cancellation is a clean shutdown, not a watcher failure;
	// any other error still ends the watcher with that error.
	stopping := ctx
	defer func() {
		if stopping.Err() != nil && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
			err = nil
		}
	}()
	// Capacity sampling needs only the database, never the scan lock that a
	// daily cycle holds through apply. It runs on its own so a long cycle or a
	// slow reconcile cannot let the published sample go stale (live
	// 2026-11-02: a 12-minute cycle starved sampling and Gitmoot refused all
	// new reviews on a measurement_unknown hold). Reports share one writer.
	quiet := *e
	quiet.stdout = &lockedWriter{w: e.stdout}
	e = &quiet
	sampling := make(chan struct{})
	if len(policy.Prevention.Targets) > 0 {
		// Sampling needs an initialized database. Create or migrate it here,
		// without the scan lock, so a cycle holding that lock on a fresh
		// installation cannot make the first sample fail.
		db, openErr := store.Open(ctx, paths.DatabaseFile)
		if openErr != nil {
			return openErr
		}
		if closeErr := db.Close(); closeErr != nil {
			return closeErr
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		// A sampler failure is recorded here, apart from the parent context,
		// so a normal signal-driven shutdown keeps its successful exit status.
		var samplerErr error
		// The goroutine gets its own copy of ctx: watchLoop reassigns the
		// variable below when it starts the trim loop.
		go func(ctx context.Context) {
			defer close(sampling)
			if samplerErr = sampleCapacityLoop(ctx, e, paths, policy); samplerErr != nil {
				cancel()
			}
		}(ctx)
		defer func() {
			cancel()
			<-sampling
			// The main loop then fails with the resulting cancellation;
			// report the cause instead.
			if samplerErr != nil && (err == nil || errors.Is(err, context.Canceled)) {
				err = samplerErr
			}
		}()
	} else {
		close(sampling)
	}
	if len(policy.Prevention.CacheTrims) > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		trimming := make(chan struct{})
		// Like a sampler failure, a lost trim report ends the watcher with
		// that error instead of a clean exit.
		var trimErr error
		go func(ctx context.Context) {
			defer close(trimming)
			if trimErr = cacheTrimLoop(ctx, e, paths, policy); trimErr != nil {
				cancel()
			}
		}(ctx)
		defer func() {
			cancel()
			<-trimming
			if trimErr != nil && (err == nil || errors.Is(err, context.Canceled)) {
				err = trimErr
			}
		}()
	}
	if scratchRegenerableConfigured(policy) {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		sweeping := make(chan struct{})
		var sweepErr error
		go func(ctx context.Context) {
			defer close(sweeping)
			if sweepErr = scratchRegenerableLoop(ctx, e, paths, policy); sweepErr != nil {
				cancel()
			}
		}(ctx)
		defer func() {
			cancel()
			<-sweeping
			if sweepErr != nil && (err == nil || errors.Is(err, context.Canceled)) {
				err = sweepErr
			}
		}()
	}
	if policy.Prevention.LowDisk.Enabled() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		lowDisk := make(chan struct{})
		var lowDiskErr error
		go func(ctx context.Context) {
			defer close(lowDisk)
			if lowDiskErr = lowDiskLoop(ctx, e, paths, policy); lowDiskErr != nil {
				cancel()
			}
		}(ctx)
		defer func() {
			cancel()
			<-lowDisk
			if lowDiskErr != nil && (err == nil || errors.Is(err, context.Canceled)) {
				err = lowDiskErr
			}
		}()
	}
	watcher, err := open()
	if err != nil {
		return err
	}
	defer func() { _ = watcher.close() }()
	// Snapshot protected directory identities before the startup scan. Events
	// queued during reconciliation still expose new, removed or replaced paths.
	protected := newProtectedWatchDirs(policy)
	// Directories awaiting their settle revisit.
	pendingSettle := map[string]bool{}
	var settleAt, churnAt time.Time
	var deferred uint64
	// Read once: the gap is fixed for this loop's lifetime.
	gap := watchChangeGap
	// Changes held back by the gap, and when they are due.
	pendingChanged := map[string]bool{}
	// Roots whose directory changed identity, and what is still owed for
	// each (reconcileWatch).
	pendingRebound := map[string]reboundState{}
	baseline := watchBaseline{}
	pendingOverflow := false
	var changeAt, lastScan time.Time
	// fullScan runs one full reconciliation. Every full scan also carries
	// the change work held back by watchChangeGap, including a pending
	// overflow, so an intervening settle or churn scan cannot persist new
	// paths without reporting them (review of #160). It then schedules the
	// settle revisit of directories it saw.
	fullScan := func(reason string, settling map[string]bool, overflow bool) error {
		changed := make(map[string]bool, len(settling)+len(pendingChanged))
		for path := range settling {
			changed[path] = true
		}
		for path := range pendingChanged {
			changed[path] = true
		}
		// Paths a scan reports from its delta, not from an event, settle
		// like any other: a clone found that way may still lack its .git.
		merged := map[string]bool{}
		if err := reconcileWatch(ctx, e, paths, policy, watchScan{reason: reason, changed: changed, revisit: settling,
			overflow: overflow || pendingOverflow, deferred: deferred, unwatched: watcher.unwatched(), merged: merged,
			rebound: pendingRebound, baseline: baseline}); err != nil {
			return err
		}
		now := time.Now()
		lastScan = now
		churnAt, deferred = time.Time{}, 0
		// A direct clone first creates an empty directory and fills .git
		// below our top-level watch. Every directory a scan saw change gets
		// a revisit after it settles, even one a revisit just covered: a
		// delete and re-clone at the same path, even reusing the inode, is
		// indistinguishable from a touch and may have been seen before its
		// .git existed (reviews of #298 and #300). The revisit is a full
		// scan, so it waits out the gap like any other; that gap, not
		// per-path bookkeeping, bounds the scan rate, so a path rewritten
		// every few seconds costs one scan per gap (live 2026-11-05: 165
		// settle scans in 2 h when revisits ran 2 s after each scan). The
		// watcher itself never acts on them.
		for path := range merged {
			pendingChanged[path] = true
		}
		for path := range pendingChanged {
			if info, err := os.Lstat(path); err == nil && info.IsDir() {
				pendingSettle[path] = true
				settleAt = now.Add(max(watchSettleDelay, gap))
			}
		}
		pendingChanged, pendingOverflow, changeAt = map[string]bool{}, false, time.Time{}
		return nil
	}
	// The startup scan is a full scan like any other, so a clone it finds
	// before its .git exists gets its settle revisit too (#310).
	if err := fullScan("startup", nil, true); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
	scanChanges := func() error { return fullScan("change", nil, false) }
	// Settling is a full scan too; it satisfies any deferred churn and any
	// held-back change work.
	settle := func() error {
		settling := pendingSettle
		pendingSettle, settleAt = map[string]bool{}, time.Time{}
		return fullScan("settled", settling, false)
	}
	churn := func() error {
		// Full reconciliation recovers even a top-level event lost during
		// protected churn or an inotify overflow.
		return fullScan("churn", nil, true)
	}
	// due picks the one scan whose time has come. A settle revisit goes
	// first: it is due when held-back changes are (both wait out the gap
	// from the same scan), and as a full scan it carries that change work, so
	// the two coalesce into one scan.
	due := func(now time.Time) func() error {
		switch {
		case !settleAt.IsZero() && !now.Before(settleAt):
			return settle
		case !changeAt.IsZero() && !now.Before(changeAt):
			return scanChanges
		case !churnAt.IsZero() && !now.Before(churnAt):
			return churn
		}
		return nil
	}
	for {
		deadline := settleAt
		for _, at := range []time.Time{churnAt, changeAt} {
			if !at.IsZero() && (deadline.IsZero() || at.Before(deadline)) {
				deadline = at
			}
		}
		eventCtx := ctx
		cancelWait := func() {}
		if !deadline.IsZero() {
			eventCtx, cancelWait = context.WithDeadline(ctx, deadline)
		}
		first, err := watcher.next(eventCtx)
		cancelWait()
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			if run := due(time.Now()); run != nil {
				if err := run(); err != nil {
					return err
				}
			}
			continue
		}
		if errors.Is(err, context.Canceled) {
			return nil
		}
		if err != nil {
			return err
		}
		var changed map[string]bool
		add := func(event watchEvent) error {
			for _, root := range event.Rebound {
				pendingRebound[root] = reboundOwed
			}
			if event.Name == "" {
				return nil
			}
			path := filepath.Join(event.Root, event.Name)
			if !event.Overflow && protected.suppress(path) {
				if deferred < ^uint64(0) {
					deferred++
				}
				if churnAt.IsZero() {
					churnAt = time.Now().Add(churnInterval)
					if err := emitDeferredWatch(e, churnAt); err != nil {
						return err
					}
				}
				return nil
			}
			if changed == nil {
				changed = make(map[string]bool)
			}
			changed[path] = true
			return nil
		}
		overflow, rescan := first.Overflow, first.Rescan
		if err := add(first); err != nil {
			return err
		}
		// One bounded burst produces one complete snapshot, never a partial
		// child-only snapshot that could become the planner's latest scan.
		burst, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
		for !overflow {
			event, err := watcher.next(burst)
			if err != nil {
				if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
					break
				}
				cancel()
				return err
			}
			overflow, rescan = event.Overflow, rescan || event.Rescan
			if err := add(event); err != nil {
				cancel()
				return err
			}
		}
		cancel()
		if ctx.Err() != nil {
			return nil
		}
		if overflow {
			// Carry events already buffered or queued in the old descriptor
			// after the overflow marker before closing it (#327).
			for _, event := range watcher.drain() {
				if err := add(event); err != nil {
					return err
				}
			}
			// The lost events may have deleted known paths in any root:
			// every scan compares each completely listed root with its
			// baseline. A rebound reports everything a root holds, which an
			// overflow justifies only for a root whose directory changed
			// (#330-#332 reviews). Its own event may be among the lost ones,
			// or decoded with the overflow and not yet returned, or the root
			// may be replaced while the watcher reopens: the roots already
			// found rebound are carried over, and each root armed before
			// the overflow is compared with what the reopened watcher armed.
			before := watcher.armed()
			for _, root := range watcher.takeRebound() {
				pendingRebound[root] = reboundOwed
			}
			// Re-arm before reconciliation: changes during the scan stay
			// queued rather than falling into an unobserved gap.
			_ = watcher.close()
			rearmed, openErr := open()
			var after map[string]os.FileInfo
			if openErr == nil {
				after = rearmed.armed()
				if after == nil {
					after = map[string]os.FileInfo{}
				}
			}
			markReplaced(pendingRebound, before, after)
			if openErr != nil {
				// The final scan still reports what the gap lost (#325).
				return errors.Join(openErr, reconcileWatch(ctx, e, paths, policy,
					watchScan{reason: "change", changed: changed, overflow: true, deferred: deferred,
						rebound: pendingRebound, baseline: baseline}))
			}
			watcher = rearmed
			protected = newProtectedWatchDirs(policy)
		}
		// A rescan keeps the protected snapshot. A child of a root that came
		// back has no identity yet, so its first touch costs one scan; a
		// snapshot taken now could absorb a replacement already queued since
		// the re-arm and suppress it as churn (review of #316).
		if !overflow && !rescan && len(changed) == 0 {
			continue
		}
		for path := range changed {
			pendingChanged[path] = true
		}
		pendingOverflow = pendingOverflow || overflow || rescan
		// Held-back changes wait out the gap from the last scan.
		if changeAt.IsZero() {
			changeAt = lastScan.Add(gap)
		}
		if run := due(time.Now()); run != nil {
			if err := run(); err != nil {
				return err
			}
		}
	}
}

// sampleCapacityLoop publishes a capacity sample every capacity_interval.
// Each attempt runs apart from the loop and is bounded by the interval, so a
// store write or measurement that hangs cannot hold the loop. A failed
// attempt is reported and retried next interval. The loop watches its own
// published sample: once the newest one is past valid_until (live
// 2026-11-04: a host thrashing on swap stalled sampling 16 minutes while
// the watcher looked healthy), it reports reason capacity_stale and returns
// an error, so the watcher exits and its supervisor restarts it.
func sampleCapacityLoop(ctx context.Context, e *env, paths config.Paths, policy config.Policy) error {
	interval := policy.Prevention.CapacityInterval.Duration()
	timer := time.NewTimer(0)
	defer timer.Stop()
	// Until a first sample succeeds, allow one validity window from start.
	validUntil := time.Now().Add(2 * interval)
	type attempt struct {
		capacity *core.CapacitySnapshot
		err      error
	}
	// The notifier runs beside the sampler: publication never waits on it.
	publish := func(*core.CapacitySnapshot, time.Time) {}
	var notifyFailed <-chan error
	if len(policy.Prevention.NotifyCommand) != 0 {
		var stopNotify func()
		publish, notifyFailed, stopNotify = startCapacityNotifier(ctx, e, paths, policy)
		defer stopNotify()
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-notifyFailed:
			return err
		case <-timer.C:
		}
		now := time.Now().UTC()
		attemptCtx, cancel := context.WithTimeout(ctx, interval)
		done := make(chan attempt, 1)
		go func() {
			capacity, err := sampleCapacity(attemptCtx, policy, paths, now, false)
			done <- attempt{capacity, err}
		}()
		stale := time.NewTimer(time.Until(validUntil))
		var result attempt
		select {
		case result = <-done:
		case <-stale.C:
			result.err = errCapacityStale
		case <-ctx.Done():
		}
		stale.Stop()
		cancel()
		if ctx.Err() != nil {
			return nil
		}
		if result.err == nil {
			if err := writeWatchReport(e, watchReport{Reason: "capacity", Capacity: result.capacity}); err != nil {
				return err
			}
			if result.capacity != nil {
				// An unknown sample (this attempt's time preceded a sample
				// another writer, such as the startup scan, stored first)
				// has no validity window; keep the current one rather than
				// declaring the published sample stale at once.
				if result.capacity.ValidUntil.After(validUntil) {
					validUntil = result.capacity.ValidUntil
				}
				publish(result.capacity, now)
			}
		} else if !time.Now().Before(validUntil) {
			staleErr := fmt.Errorf("capacity sample stale since %s: %w", validUntil.UTC().Format(time.RFC3339), result.err)
			if err := writeWatchReport(e, watchReport{Reason: "capacity_stale", Error: staleErr.Error()}); err != nil {
				return errors.Join(staleErr, err)
			}
			return staleErr
		} else if err := writeWatchReport(e, watchReport{Reason: "capacity", Error: "capacity sample failed: " + result.err.Error()}); err != nil {
			return err
		}
		timer.Reset(time.Until(now.Add(interval)))
	}
}

// errCapacityStale marks an attempt still unfinished when the published
// sample expired.
var errCapacityStale = errors.New("sampling attempt did not finish")

// lockedWriter serializes whole report lines from concurrent writers.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// Only explicitly protected directories immediately below a watched root
// qualify. Missing paths are tracked so their creation cannot be suppressed.
type protectedWatchDirs map[string]os.FileInfo

func newProtectedWatchDirs(policy config.Policy) protectedWatchDirs {
	roots := make(map[string]bool, len(policy.Roots))
	for _, root := range policy.Roots {
		roots[root.Path] = true
	}
	dirs := make(protectedWatchDirs)
	for _, path := range policy.Protect.Paths {
		if !roots[filepath.Dir(path)] {
			continue
		}
		if info, err := os.Lstat(path); err == nil && info.IsDir() {
			dirs[path] = info
		} else {
			dirs[path] = nil
		}
	}
	return dirs
}

func (dirs protectedWatchDirs) suppress(path string) bool {
	prior, tracked := dirs[path]
	if !tracked {
		return false
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() {
		dirs[path] = nil
		return false
	}
	dirs[path] = info
	return prior != nil && os.SameFile(prior, info) && prior.Mode() == info.Mode()
}

func emitDeferredWatch(e *env, due time.Time) error {
	encoded, err := json.Marshal(watchReport{
		Reason: "deferred", Paths: []watchGuidance{}, Incomplete: true,
		DeferredEvents: 1, NextReconcileAt: &due,
	})
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(e.stdout, string(encoded))
	return err
}

// watchScan is one reconciliation request.
type watchScan struct {
	reason string
	// changed holds the paths events reported.
	changed map[string]bool
	// revisit holds the directories this scan revisits after they settled.
	revisit  map[string]bool
	overflow bool
	deferred uint64
	// unwatched lists the roots the watcher could not arm.
	unwatched []skippedRoot
	// merged, when not nil, receives the paths this scan reports from the
	// scan delta rather than from an event.
	merged map[string]bool
	// rebound holds the roots whose directory changed identity and what is
	// still owed for each; a root stays until a complete listing of it
	// resolves its baseline.
	rebound map[string]reboundState
	// baseline, when not nil, holds each root's top-level paths as the
	// watcher's last complete scan found them; a complete scan replaces it.
	baseline watchBaseline
}

// watchBaseline maps each configured root to the top-level paths the
// watcher's own last complete scan found under it. It is the watcher's
// observation, not the latest scan in the store: a scan of other roots
// (janitor scan <root>) or an incomplete scan says nothing about a root.
type watchBaseline map[string][]string

// reboundState is what a root whose directory changed identity still owes;
// the zero value means it did not change.
type reboundState uint8

const (
	reboundNone reboundState = iota
	// reboundOwed: the paths the root holds are still to be reported.
	reboundOwed
	// reboundReported: they were; only a complete listing that resolves
	// the root's baseline remains.
	reboundReported
)

// markReplaced marks owed every root armed before an overflow whose
// directory is not the one armed after it. When the reopened watcher
// succeeded (after != nil), a root it could not arm already failed its
// reopen-time identity check and stays marked even if the directory returns
// before this check runs (#334). When reopening failed (after == nil), the
// path is checked directly; one whose identity cannot be read (gone,
// unreadable, an I/O error) is marked too. That is the safe direction: a
// rebound costs one report of the paths the root really holds, while a
// missed replacement loses its guidance for good (#332 review).
func markReplaced(rebound map[string]reboundState, before, after map[string]os.FileInfo) {
	for root, info := range before {
		if now, ok := after[root]; ok {
			if !os.SameFile(now, info) {
				rebound[root] = reboundOwed
			}
			continue
		}
		if after != nil || !sameDirectory(root, info) {
			rebound[root] = reboundOwed
		}
	}
}

// sameDirectory reports whether path still names the directory info
// describes.
func sameDirectory(path string, info os.FileInfo) bool {
	now, err := os.Lstat(path)
	return err == nil && os.SameFile(now, info)
}

func reconcileWatch(ctx context.Context, e *env, paths config.Paths, policy config.Policy, req watchScan) error {
	reason, changed, overflow := req.reason, req.changed, req.overflow
	quiet, err := watchEnv(ctx, e, paths)
	if err != nil {
		return err
	}
	// Background inventory is local and rules-only; neither planning nor
	// Jev nor an action engine is invoked by this path.
	var scanID string
	// A scheduled cycle holds this lock from its scan through its quarantine
	// apply; scanning in between would make that apply refuse its plan.
	unlockScan, err := lockScan(ctx, paths.StateDir)
	if err != nil {
		return err
	}
	// Nothing here expires a workspace, so no archive is bound: the walk for
	// dependents read gigabytes per scan (live 2026-12-26).
	err = runScan(ctx, quiet, nil, scanOptions{noDeepSize: true, noArchiveBind: true, recordScanID: &scanID})
	unlockScan()
	if err != nil {
		return err
	}
	// The scan is already stored; finish reporting its paths even if ctx was
	// cancelled while history was trimming, so a restart does not find them
	// already in the prior scan and never report them (#361). Only reads may
	// outlive ctx: a write waits up to two minutes for another writer, and the
	// watcher's exit on a stale capacity sample waits for this function.
	reportCtx := context.WithoutCancel(ctx)
	db, err := store.OpenReadOnly(reportCtx, paths.DatabaseFile)
	if err != nil {
		return err
	}
	defer db.Close()
	var scan core.Scan
	var entries []core.Entry
	err = db.Read(reportCtx, func(tx *store.Tx) error {
		var err error
		scan, err = tx.Scan(reportCtx, scanID)
		if err != nil {
			return err
		}
		entries, err = tx.Entries(reportCtx, scan.ID)
		return err
	})
	if err != nil {
		return err
	}
	report := watchReport{Reason: reason, ScanID: scan.ID, Reconciled: overflow,
		Paths: []watchGuidance{}, DeferredEvents: req.deferred, UnwatchedRoots: req.unwatched}
	// A stopped watcher reports its paths without these measurements.
	report.Capacity, err = sampleCapacity(ctx, policy, paths, time.Now().UTC(), false)
	if err != nil && ctx.Err() == nil {
		return err
	}
	report.DiskAlerts, err = reportDiskPressure(ctx, policy, paths, scan.ID, time.Now().UTC())
	if err != nil && ctx.Err() == nil {
		return err
	}
	filesystemComplete := true
	// listedRoots marks each root whose own top-level listing is complete.
	listedRoots := map[string]bool{}
	for _, collector := range scan.Collectors {
		switch collector.Name {
		case collect.CollectorFilesystem, collect.CollectorGit, collect.CollectorProcesses, collect.CollectorServices:
			report.Incomplete = report.Incomplete || collector.Status != core.CollectorRan
		default:
			report.Incomplete = report.Incomplete || collector.Status == core.CollectorPartial || collector.Status == core.CollectorFailed
		}
		if collector.Name != collect.CollectorFilesystem {
			continue
		}
		filesystemComplete = collector.Status == core.CollectorRan
		if collector.Status == core.CollectorRan || collector.Status == core.CollectorPartial {
			for _, root := range scan.Roots {
				listedRoots[root] = !slices.Contains(collector.IncompleteRoots, root)
			}
		}
	}
	// absenceObserved reports whether a path missing from this scan is
	// observed absent: its root's listing is complete, whatever happened
	// in other roots (#322). A path below the top level needs the whole walk.
	absenceObserved := func(path string) bool {
		listed, ok := listedRoots[filepath.Dir(path)]
		return filesystemComplete || ok && listed
	}
	byPath := make(map[string]core.Entry, len(entries))
	for _, entry := range entries {
		byPath[entry.Path] = entry
	}
	// flag puts a path in the report; discover also settles it, as a path
	// found other than by an event may still be filling in.
	flag := func(path string) {
		if changed == nil {
			changed = make(map[string]bool)
		}
		changed[path] = true
	}
	discover := func(path string) {
		flag(path)
		if req.merged != nil {
			req.merged[path] = true
		}
	}
	if req.baseline != nil {
		// One index of the configured roots, to group their direct children.
		top := make(map[string][]string, len(scan.Roots))
		for _, root := range scan.Roots {
			top[root] = nil
		}
		for _, entry := range entries {
			if children, ok := top[filepath.Dir(entry.Path)]; ok {
				top[filepath.Dir(entry.Path)] = append(children, entry.Path)
			}
		}
		for _, root := range scan.Roots {
			// Every complete listing is compared with the root's baseline
			// before replacing it, flagged or not: a root replaced or moved
			// aside whole gives no event per child, and a scan may see it
			// before the watcher reads the root's own event (#320 round 6).
			// A rebound root whose listing is incomplete reports its losses
			// as unknown and stays pending; another incomplete root keeps
			// its baseline and claims nothing.
			listed := listedRoots[root]
			state := req.rebound[root]
			if listed || state != reboundNone {
				for _, path := range req.baseline[root] {
					if _, ok := byPath[path]; !ok {
						flag(path)
					}
				}
			}
			if state == reboundOwed {
				// The root's directory changed identity and the names queued
				// around it were dropped: whatever this scan found in it is
				// reported and settles, once per rebound and complete listing
				// or not, as no per-name event can say which of these
				// changed (#328, #330 reviews). A scan that found nothing
				// in a root it could not list (still missing, say) has
				// observed nothing, so the report stays owed (#331 review).
				for _, path := range top[root] {
					discover(path)
				}
				if listed || len(top[root]) != 0 {
					req.rebound[root] = reboundReported
				}
			}
			if listed {
				delete(req.rebound, root)
				req.baseline[root] = top[root]
			}
		}
	}
	if overflow || len(req.unwatched) != 0 {
		// Merge the complete-scan delta with delivered events. The lost
		// window can contain entries unrelated to the queued event paths.
		// A root the watcher could not arm delivers no events at all, so
		// its delta is merged on every scan; otherwise a scan run for an
		// unrelated event would record a new path there unreported.
		for _, entry := range entries {
			if !overflow && !withinUnwatched(entry.Path, req.unwatched) {
				continue
			}
			for _, evidence := range entry.Evidence {
				if evidence.Signal == "new_since_prior_scan" {
					discover(entry.Path)
					break
				}
			}
		}
	}
	keys := make([]string, 0, len(changed))
	for path := range changed {
		keys = append(keys, path)
	}
	sort.Strings(keys)
	for _, path := range keys {
		guidance := watchGuidance{Path: path}
		entry, ok := byPath[path]
		if !ok {
			guidance.ObservedAbsent = absenceObserved(path)
			guidance.Unknown = !guidance.ObservedAbsent
		} else {
			class := plan.Classify(entry, policy)
			guidance.Class = class.Class
			guidance.Unknown = len(entry.Protections) != 0 && report.Incomplete
			for _, evidence := range entry.Evidence {
				if evidence.Signal == "new_since_prior_scan" {
					guidance.New = true
					break
				}
			}
			// Canonical-location guidance goes to a new path, or to one this
			// scan revisits after it settled; a path carried only by an
			// unrelated event gets none.
			if guidance.New || req.revisit[path] {
				for _, root := range policy.CanonicalRoots {
					if root.Class == class.Class && !core.PathWithin(path, root.Path) {
						guidance.CanonicalLocation = filepath.Join(root.Path, filepath.Base(path))
						break
					}
				}
			}
		}
		report.Paths = append(report.Paths, guidance)
	}
	return writeWatchReport(e, report)
}

func writeWatchReport(e *env, report watchReport) error {
	encoded, err := json.Marshal(report)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(e.stdout, string(encoded))
	return err
}

func withinUnwatched(path string, unwatched []skippedRoot) bool {
	for _, root := range unwatched {
		if core.PathWithin(path, root.Path) {
			return true
		}
	}
	return false
}
