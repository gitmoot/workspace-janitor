//go:build linux

package cli

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gitmoot/workspace-janitor/internal/config"
	"github.com/gitmoot/workspace-janitor/internal/store"
)

type watchSink struct {
	mu      sync.Mutex
	pending []byte
	reports chan watchReport
}

func (s *watchSink) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending = append(s.pending, p...)
	for {
		end := bytes.IndexByte(s.pending, '\n')
		if end < 0 {
			break
		}
		var report watchReport
		if err := json.Unmarshal(s.pending[:end], &report); err != nil {
			return 0, err
		}
		s.reports <- report
		s.pending = s.pending[end+1:]
	}
	return len(p), nil
}

func watchFixture(t *testing.T) (*fixture, string, string) {
	t.Helper()
	f := newFixture(t)
	root := filepath.Join(f.home, "workspace")
	canonical := filepath.Join(f.home, "canonical")
	for _, path := range []string{root, canonical} {
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	f.writePolicy(t, "roots:\n  - path: "+root+"\ncanonical_roots:\n  - class: primary_project\n    path: "+canonical+"\ncollectors:\n  git: true\n  processes: false\n  services: false\nprevention:\n  min_free_percent: 0\n  min_free_bytes: 0\n")
	return f, root, canonical
}

func nextWatchReport(t *testing.T, reports <-chan watchReport, path string) watchReport {
	t.Helper()
	deadline := time.NewTimer(15 * time.Second)
	defer deadline.Stop()
	for {
		select {
		case report := <-reports:
			if path == "" {
				return report
			}
			for _, guidance := range report.Paths {
				if guidance.Path == path {
					return report
				}
			}
		case <-deadline.C:
			t.Fatalf("watcher did not report %s", path)
		}
	}
}

func guidanceFor(t *testing.T, report watchReport, path string) watchGuidance {
	t.Helper()
	for _, guidance := range report.Paths {
		if guidance.Path == path {
			return guidance
		}
	}
	t.Fatalf("missing guidance for %s: %+v", path, report)
	return watchGuidance{}
}

func TestWatchCreateRenameDeleteGuidesCloneWithoutMoving(t *testing.T) {
	f, root, canonical := watchFixture(t)
	staging := filepath.Join(f.home, "staging-clone")
	if output, err := exec.Command("git", "init", "-q", staging).CombinedOutput(); err != nil {
		t.Fatalf("fixture clone: %v %s", err, output)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	sink := &watchSink{reports: make(chan watchReport, 32)}
	done := make(chan ExitCode, 1)
	go func() {
		done <- Run(ctx, Options{Args: []string{"watch"}, Stdout: sink, Stderr: io.Discard,
			Lookup: config.MapLookup(f.env)})
	}()
	if report := nextWatchReport(t, sink.reports, ""); report.Reason != "startup" || !report.Reconciled {
		t.Fatalf("startup did not reconcile: %+v", report)
	}
	clone := filepath.Join(root, "review-clone")
	if err := os.Rename(staging, clone); err != nil {
		t.Fatal(err)
	}
	created := guidanceFor(t, nextWatchReport(t, sink.reports, clone), clone)
	if !created.New || created.Class != "primary_project" || created.CanonicalLocation != filepath.Join(canonical, "review-clone") {
		t.Fatalf("new clone lacked canonical guidance: %+v", created)
	}
	if _, err := os.Stat(clone); err != nil {
		t.Fatalf("watcher moved or removed the clone: %v", err)
	}
	renamed := filepath.Join(root, "review-renamed")
	if err := os.Rename(clone, renamed); err != nil {
		t.Fatal(err)
	}
	renameReport := nextWatchReport(t, sink.reports, renamed)
	if !guidanceFor(t, renameReport, clone).ObservedAbsent || !guidanceFor(t, renameReport, renamed).New {
		t.Fatalf("rename inventory was not reconciled: %+v", renameReport)
	}
	if err := os.RemoveAll(renamed); err != nil {
		t.Fatal(err)
	}
	deleted := guidanceFor(t, nextWatchReport(t, sink.reports, renamed), renamed)
	if !deleted.ObservedAbsent || deleted.Unknown {
		t.Fatalf("deletion was not observed from a complete scan: %+v", deleted)
	}
	cancel()
	select {
	case code := <-done:
		if code != ExitOK {
			t.Fatalf("watch stopped with exit %d", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("watcher did not stop on cancellation")
	}
}

// An owner may delete or replace a configured root at any time. The watcher
// must keep running and reconciling the remaining roots when a root is
// deleted and replaced by a file under it, and when it starts with roots that
// are missing, files, or below a file (live 2026-12-08: a deleted root
// crash-looped janitor-watch and stalled capacity sampling). Reports list the
// roots it cannot watch with the cause, and a root that comes back is watched
// again without a restart.
func TestWatchSurvivesDeletedRoots(t *testing.T) {
	f := newFixture(t)
	root := filepath.Join(f.home, "workspace")
	doomed := filepath.Join(f.home, "doomed")
	gone := filepath.Join(f.home, "never-created")
	file := filepath.Join(f.home, "now-a-file")
	underFile := filepath.Join(file, "below-a-file") // lstat fails with ENOTDIR
	for _, path := range []string{root, doomed} {
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	policy := "roots:\n"
	for _, path := range []string{root, doomed, gone, file, underFile} {
		policy += "  - path: " + path + "\n"
	}
	// A threshold every volume crosses, so each scan measures every root.
	f.writePolicy(t, policy+"collectors:\n  git: false\n  processes: false\n  services: false\nprevention:\n  min_free_percent: 100\n")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	sink := &watchSink{reports: make(chan watchReport, 32)}
	var stderr bytes.Buffer
	done := make(chan ExitCode, 1)
	go func() {
		done <- Run(ctx, Options{Args: []string{"watch"}, Stdout: sink, Stderr: &lockedWriter{w: &stderr},
			Lookup: config.MapLookup(f.env)})
	}()
	waitUntil := func(what string, match func(watchReport) bool) watchReport {
		t.Helper()
		deadline := time.After(15 * time.Second)
		for {
			select {
			case code := <-done:
				t.Fatalf("watcher exited with %d: %s", code, stderr.String())
			case report := <-sink.reports:
				if match(report) {
					return report
				}
			case <-deadline:
				t.Fatalf("watcher did not report %s: %s", what, stderr.String())
			}
		}
	}
	waitFor := func(path string) {
		t.Helper()
		waitUntil(path, func(report watchReport) bool {
			for _, guidance := range report.Paths {
				if guidance.Path == path {
					return true
				}
			}
			return false
		})
	}
	unwatched := func(report watchReport) []string {
		var paths []string
		for _, root := range report.UnwatchedRoots {
			paths = append(paths, root.Path)
		}
		sort.Strings(paths)
		return paths
	}
	startup := waitUntil("startup", func(report watchReport) bool { return report.Reason == "startup" && report.Reconciled })
	want := []string{gone, file, underFile}
	sort.Strings(want)
	if got := unwatched(startup); !slices.Equal(got, want) {
		t.Fatalf("startup report lists unwatched roots %v, want %v", got, want)
	}
	for _, root := range startup.UnwatchedRoots {
		if root.Reason == "" || strings.Contains(root.Reason, root.Path) {
			t.Fatalf("unwatched root %s: reason %q should give the cause alone", root.Path, root.Reason)
		}
	}
	if err := os.RemoveAll(doomed); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(doomed, nil, 0600); err != nil {
		t.Fatal(err)
	}
	// The deletion re-arms the watcher; later changes in the remaining root
	// are still seen and reconciled.
	created := filepath.Join(root, "after-deletion")
	if err := os.Mkdir(created, 0700); err != nil {
		t.Fatal(err)
	}
	waitFor(created)
	// A root that comes back, whether replaced by a file and restored or
	// missing at startup and created later, is watched again without a
	// restart: a scan reports it watched, and a new clone in it is reported
	// from its own event.
	if err := os.Remove(doomed); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{doomed, gone} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	want = []string{file, underFile}
	sort.Strings(want)
	waitUntil("both roots watched again", func(report watchReport) bool {
		return report.ScanID != "" && slices.Equal(unwatched(report), want)
	})
	for _, path := range []string{filepath.Join(doomed, "clone"), filepath.Join(gone, "clone")} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		waitFor(path)
	}
	cancel()
	select {
	case code := <-done:
		if code != ExitOK {
			t.Fatalf("watch stopped with exit %d: %s", code, stderr.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("watcher did not stop on cancellation")
	}
}

// A clone found in a root that comes back is reported from the scan delta,
// not from an event, and may still lack its .git at that moment. It still
// gets a settle revisit, which classifies it once the clone is complete.
func TestWatchSettlesCloneFoundInReturnedRoot(t *testing.T) {
	f, root, canonical := watchFixture(t)
	late := filepath.Join(f.home, "late")
	f.writePolicy(t, "roots:\n  - path: "+root+"\n  - path: "+late+"\ncanonical_roots:\n  - class: primary_project\n    path: "+canonical+"\ncollectors:\n  git: true\n  processes: false\n  services: false\nprevention:\n  min_free_percent: 0\n  min_free_bytes: 0\n")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sink := &watchSink{reports: make(chan watchReport, 16)}
	done := make(chan ExitCode, 1)
	go func() {
		done <- Run(ctx, Options{Args: []string{"watch"}, Stdout: sink, Stderr: io.Discard,
			Lookup: config.MapLookup(f.env)})
	}()
	nextWatchReport(t, sink.reports, "")
	clone := filepath.Join(late, "clone")
	if err := os.MkdirAll(clone, 0700); err != nil {
		t.Fatal(err)
	}
	nextWatchReport(t, sink.reports, clone) // found incomplete when the root re-arms
	if output, err := exec.Command("git", "init", "-q", clone).CombinedOutput(); err != nil {
		t.Fatalf("finish clone: %v %s", err, output)
	}
	for {
		report := nextWatchReport(t, sink.reports, clone)
		if report.Reason != "settled" {
			continue
		}
		guidance := guidanceFor(t, report, clone)
		if guidance.Class != "primary_project" || guidance.CanonicalLocation != filepath.Join(canonical, "clone") {
			t.Fatalf("settled clone lacked guidance: %+v", guidance)
		}
		break
	}
	cancel()
	if code := <-done; code != ExitOK {
		t.Fatalf("watch stopped with exit %d", code)
	}
}

// A clone made while the watcher was stopped is found by the startup scan
// against the stored inventory, and may still lack its .git at that moment.
// It gets the same settle revisit as a clone seen live (#310).
func TestWatchSettlesCloneFoundAtStartup(t *testing.T) {
	f, root, canonical := watchFixture(t)
	if _, stderr, code := f.run(t, "scan"); code != ExitOK {
		t.Fatalf("prior scan exited %d: %s", code, stderr)
	}
	clone := filepath.Join(root, "offline-clone")
	if err := os.Mkdir(clone, 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sink := &watchSink{reports: make(chan watchReport, 16)}
	done := make(chan ExitCode, 1)
	go func() {
		done <- Run(ctx, Options{Args: []string{"watch"}, Stdout: sink, Stderr: io.Discard,
			Lookup: config.MapLookup(f.env)})
	}()
	if report := nextWatchReport(t, sink.reports, clone); report.Reason != "startup" || !guidanceFor(t, report, clone).New {
		t.Fatalf("startup did not report the offline clone as new: %+v", report)
	}
	// Finishing the clone writes below it only; no top-level event follows.
	if output, err := exec.Command("git", "init", "-q", clone).CombinedOutput(); err != nil {
		t.Fatalf("finish clone: %v %s", err, output)
	}
	for {
		report := nextWatchReport(t, sink.reports, clone)
		if report.Reason != "settled" {
			continue
		}
		guidance := guidanceFor(t, report, clone)
		if guidance.Class != "primary_project" || guidance.CanonicalLocation != filepath.Join(canonical, "offline-clone") {
			t.Fatalf("settled clone lacked guidance: %+v", guidance)
		}
		break
	}
	cancel()
	if code := <-done; code != ExitOK {
		t.Fatalf("watch stopped with exit %d", code)
	}
}

// Two configured roots can name one directory through a symlinked parent,
// and the kernel gives both one watch descriptor. Whichever order they are
// configured or come back in, the directory is watched under its own path,
// the alias stays listed unwatched with why, and events never go to the
// alias, which a retargeted link could make name another directory.
func TestWatchAliasOfAWatchedDirectoryStaysUnwatched(t *testing.T) {
	for _, order := range []string{"alias returns", "alias first", "both return, alias first"} {
		t.Run(order, func(t *testing.T) {
			dir := t.TempDir()
			root := filepath.Join(dir, "workspace")
			link := filepath.Join(dir, "link")
			alias := filepath.Join(link, "workspace")
			roots := []string{root, alias}
			if order != "alias returns" {
				roots = []string{alias, root}
				if err := os.Symlink(dir, link); err != nil {
					t.Fatal(err)
				}
			}
			if order != "both return, alias first" {
				if err := os.Mkdir(root, 0700); err != nil {
					t.Fatal(err)
				}
			}
			w, err := openTopWatcher(roots)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = w.close() }()
			switch order {
			case "alias returns":
				if err := os.Symlink(dir, link); err != nil {
					t.Fatal(err)
				}
				// Unwatched still, but scannable again: the scan that
				// lists its paths needs the rescan (#318).
				if changed, err := w.rearm(); err != nil || !changed {
					t.Fatalf("rearm = %v, %v; want a change for the alias that became scannable", changed, err)
				}
			case "both return, alias first":
				// Both roots were skipped at startup and are retried in
				// configuration order, the alias first.
				if err := os.Mkdir(root, 0700); err != nil {
					t.Fatal(err)
				}
				if changed, err := w.rearm(); err != nil || !changed {
					t.Fatalf("rearm = %v, %v; want the returned directory armed", changed, err)
				}
			}
			if got := w.unwatched(); len(got) != 1 || got[0].Path != alias || got[0].Reason != "same directory as "+root {
				t.Fatalf("unwatched = %+v, want only %s as the same directory as %s", got, alias, root)
			}
			if err := os.Mkdir(filepath.Join(root, "child"), 0700); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			for {
				event, err := w.next(ctx)
				if err != nil {
					t.Fatalf("child event never reached %s: %v", root, err)
				}
				if event.Name != "child" {
					continue
				}
				if event.Root != root {
					t.Fatalf("child event went to %s, want %s", event.Root, root)
				}
				break
			}
		})
	}
}

// A root below a symlinked parent keeps naming its path when the link is
// retargeted, but its watch still observes the old directory. The watcher
// rebinds it to the directory it names now: events from the old directory
// never reach it, and events from the new one do.
func TestWatchRebindsARootBelowARetargetedLink(t *testing.T) {
	dir := t.TempDir()
	before, after := filepath.Join(dir, "before"), filepath.Join(dir, "after")
	for _, path := range []string{filepath.Join(before, "workspace"), filepath.Join(after, "workspace")} {
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(before, link); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(link, "workspace")
	w, err := openTopWatcher([]string{root})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.close() }()
	// Retarget atomically, as a deploy switching a "current" link does.
	staged := filepath.Join(dir, "link.new")
	if err := os.Symlink(after, staged); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(staged, link); err != nil {
		t.Fatal(err)
	}
	w.retryAt = time.Time{}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if event, err := w.next(ctx); err != nil || !event.Rescan {
		t.Fatalf("retargeted root: next = %+v, %v; want a rescan", event, err)
	}
	for _, path := range []string{filepath.Join(before, "workspace", "old"), filepath.Join(after, "workspace", "new")} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for {
		event, err := w.next(ctx)
		if err != nil {
			t.Fatalf("event from the new directory never arrived: %v", err)
		}
		if event.Name == "old" {
			t.Fatalf("event from the old directory reached %s", event.Root)
		}
		if event.Name == "new" && event.Root == root {
			break
		}
	}
}

// A root whose watch changes identity (replaced in place, moved aside, or
// moved away and straight back) is that root's change alone. The watcher
// unbinds it and returns a rescan naming it; another root's queued deletion
// still arrives, and nothing overflows every watch. Whether the retry or the
// queue read comes first must not matter (#319, #320 reviews).
func TestWatchRootChangeRebindsOnlyThatRoot(t *testing.T) {
	for _, change := range []string{"replaced", "moved aside", "moved and restored"} {
		for _, retryFirst := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, retry first %v", change, retryFirst), func(t *testing.T) {
				dir := t.TempDir()
				a, b, aside := filepath.Join(dir, "a"), filepath.Join(dir, "b"), filepath.Join(dir, "aside")
				for _, root := range []string{a, b} {
					if err := os.MkdirAll(filepath.Join(root, "child"), 0700); err != nil {
						t.Fatal(err)
					}
				}
				w, err := openTopWatcher([]string{a, b})
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = w.close() }()
				if err := os.Rename(a, aside); err != nil {
					t.Fatal(err)
				}
				switch change {
				case "replaced":
					err = os.Mkdir(a, 0700)
				case "moved and restored":
					err = os.Rename(aside, a)
				}
				if err != nil {
					t.Fatal(err)
				}
				if change != "moved and restored" {
					if err := os.Mkdir(filepath.Join(aside, "elsewhere"), 0700); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.Remove(filepath.Join(b, "child")); err != nil {
					t.Fatal(err)
				}
				if retryFirst {
					w.retryAt = time.Time{}
				}
				ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
				defer cancel()
				for rebound, deleted := false, false; !rebound || !deleted; {
					event, err := w.next(ctx)
					switch {
					case err != nil:
						t.Fatalf("rescan naming %s (%v) or deletion in %s (%v) missing: %v", a, rebound, b, deleted, err)
					case event.Overflow:
						t.Fatal("one root's change overflowed every watch")
					}
					rebound = rebound || event.Rescan && slices.Equal(event.Rebound, []string{a})
					deleted = deleted || event.Root == b && event.Name == "child"
				}
				if change == "moved aside" {
					return
				}
				if err := os.Mkdir(filepath.Join(a, "after"), 0700); err != nil {
					t.Fatal(err)
				}
				for {
					event, err := w.next(ctx)
					if err != nil {
						t.Fatalf("%s is no longer watched: %v", a, err)
					}
					if event.Root == a && event.Name == "after" {
						break
					}
				}
			})
		}
	}
}

// A skipped root that comes back must not cost the other roots their queued
// events: reopening the watcher would discard them, and the full scan after
// it reports only new paths, never a known one that went away (post-merge
// review of #307, P1).
func TestWatchKeepsQueuedDeletionWhenAnotherRootReturns(t *testing.T) {
	f, root, _ := watchFixture(t)
	late := filepath.Join(f.home, "late")
	f.writePolicy(t, "roots:\n  - path: "+root+"\n  - path: "+late+"\ncollectors:\n  git: false\n  processes: false\n  services: false\nprevention:\n  min_free_percent: 0\n  min_free_bytes: 0\n")
	known := filepath.Join(root, "known")
	if err := os.Mkdir(known, 0700); err != nil {
		t.Fatal(err)
	}
	if _, stderr, code := f.run(t, "scan"); code != ExitOK {
		t.Fatalf("prior scan exited %d: %s", code, stderr)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sink := &watchSink{reports: make(chan watchReport, 16)}
	e := &env{opts: &globalOpts{format: "json"}, stdout: sink, stderr: io.Discard, lookup: config.MapLookup(f.env)}
	paths, err := e.resolvePaths()
	if err != nil {
		t.Fatal(err)
	}
	policy, err := e.loadPolicy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	opens := 0
	open := func() (eventWatcher, error) {
		opens++
		w, err := openTopWatcher([]string{root, late})
		if err != nil || opens > 1 {
			return w, err
		}
		// The deletion waits unread in the descriptor when the missing root
		// comes back on the very first retry.
		if err := os.Mkdir(late, 0700); err != nil {
			t.Error(err)
		}
		if err := os.Remove(known); err != nil {
			t.Error(err)
		}
		w.retryAt = time.Time{}
		return w, nil
	}
	done := make(chan error, 1)
	go func() { done <- watchLoop(ctx, e, paths, policy, open, watchChurnInterval) }()
	deadline := time.After(10 * time.Second)
	for {
		var report watchReport
		select {
		case report = <-sink.reports:
		case err := <-done:
			t.Fatalf("watch loop exited: %v", err)
		case <-deadline:
			t.Fatalf("deletion of %s was never reported", known)
		}
		if slices.ContainsFunc(report.Paths, func(g watchGuidance) bool { return g.Path == known && g.ObservedAbsent }) {
			break
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// A root's watch may change identity with events still queued, or lose them.
// The queued names are dropped and the root is reconciled whole: its scan
// reports what the root's baseline (the watcher's own last complete scan)
// lost. The queue is
// read only once every change is made, so no case passes on an event read
// before it. Probes from the #320 reviews: a child deleted just after the
// same directory came back; a parent renamed (no event on the root itself)
// with a child created only in the detached directory; a root replaced
// after a scan of another root became the latest scan in the store; and a
// root replaced while another configured root was missing at startup.
func TestWatchReboundRootReportsWhatItsPriorInventoryLost(t *testing.T) {
	const missing = " while another root was missing"
	for _, change := range []string{"moved and restored", "moved and restored" + missing, "parent renamed", "replaced after another root's scan", "replaced" + missing} {
		t.Run(change, func(t *testing.T) {
			f, _, _ := watchFixture(t)
			parent := filepath.Join(f.home, "parent")
			root := filepath.Join(parent, "workspace")
			other := filepath.Join(f.home, "other")
			known := filepath.Join(root, "known")
			dirs := []string{known, other}
			base, otherMissing := strings.CutSuffix(change, missing)
			if otherMissing {
				dirs = dirs[:1]
			}
			for _, dir := range dirs {
				if err := os.MkdirAll(dir, 0700); err != nil {
					t.Fatal(err)
				}
			}
			f.writePolicy(t, "roots:\n  - path: "+root+"\n  - path: "+other+"\ncollectors:\n  git: false\n  processes: false\n  services: false\nprevention:\n  min_free_percent: 0\n  min_free_bytes: 0\n")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			sink := &watchSink{reports: make(chan watchReport, 16)}
			e := &env{opts: &globalOpts{format: "json"}, stdout: sink, stderr: io.Discard, lookup: config.MapLookup(f.env)}
			paths, err := e.resolvePaths()
			if err != nil {
				t.Fatal(err)
			}
			policy, err := e.loadPolicy(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			gate := make(chan struct{})
			open := func() (eventWatcher, error) {
				w, err := openTopWatcher([]string{root, other})
				return &gatedWatcher{eventWatcher: w, gate: gate}, err
			}
			done := make(chan error, 1)
			go func() { done <- watchLoop(ctx, e, paths, policy, open, watchChurnInterval) }()
			deadline := time.After(20 * time.Second)
			next := func() watchReport {
				select {
				case report := <-sink.reports:
					return report
				case err := <-done:
					t.Fatalf("watch loop exited: %v", err)
				case <-deadline:
					t.Fatalf("deletion of %s was never reported", known)
				}
				return watchReport{}
			}
			for next().Reason != "startup" {
			}
			// The startup scan inventoried known; change the root after it.
			elsewhere := filepath.Join(root, "elsewhere")
			switch base {
			case "moved and restored":
				aside := filepath.Join(parent, "aside")
				for _, step := range [][2]string{{root, aside}, {aside, root}} {
					if err := os.Rename(step[0], step[1]); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.Remove(known); err != nil {
					t.Fatal(err)
				}
			case "replaced after another root's scan", "replaced":
				if base == "replaced after another root's scan" {
					if _, stderr, code := f.run(t, "scan", other); code != ExitOK {
						t.Fatalf("scan of %s exited %d: %s", other, code, stderr)
					}
				}
				if err := os.Rename(root, filepath.Join(parent, "aside")); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(root, 0700); err != nil {
					t.Fatal(err)
				}
			case "parent renamed":
				detached := filepath.Join(f.home, "parent.old")
				if err := os.Rename(parent, detached); err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(root, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(filepath.Join(detached, "workspace", "elsewhere"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			// The other root's return makes the next scan complete; the
			// startup scan was not, so no baseline names known.
			if otherMissing {
				if err := os.Mkdir(other, 0700); err != nil {
					t.Fatal(err)
				}
			}
			close(gate)
			for {
				report := next()
				// A name from the detached directory may be checked under the
				// root, never reported present there.
				if slices.ContainsFunc(report.Paths, func(g watchGuidance) bool {
					return g.Path == elsewhere && !g.ObservedAbsent && !g.Unknown
				}) {
					t.Fatalf("reported %s present, a path only the detached directory had: %+v", elsewhere, report.Paths)
				}
				if slices.ContainsFunc(report.Paths, func(g watchGuidance) bool { return g.Path == known && g.ObservedAbsent }) {
					break
				}
			}
			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

// gatedWatcher holds back every read of its watcher until gate closes, so a
// test can finish a sequence of changes before any event is consumed.
type gatedWatcher struct {
	eventWatcher
	gate <-chan struct{}
}

func (g *gatedWatcher) next(ctx context.Context) (watchEvent, error) {
	select {
	case <-g.gate:
	case <-ctx.Done():
		return watchEvent{}, ctx.Err()
	}
	return g.eventWatcher.next(ctx)
}

// A queue overflow loses events for every root, deletions included, and the
// scan after it finds only new paths in its delta. Every root is therefore
// compared with its baseline, so a known path deleted in the lost window is
// still reported absent (#320 round-4 review), also by the final scan when
// the watcher cannot be reopened (#325). An overflow is no rebound: an
// unchanged path is not reported (#330 post-merge review).
func TestWatchOverflowReportsWhatABaselineLost(t *testing.T) {
	for _, reopenFails := range []bool{false, true} {
		t.Run(fmt.Sprintf("reopen fails %v", reopenFails), func(t *testing.T) {
			f, root, _ := watchFixture(t)
			known, kept := filepath.Join(root, "known"), filepath.Join(root, "kept")
			for _, dir := range []string{known, kept} {
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
			}
			// A prior scan, so startup finds nothing new to report.
			if _, stderr, code := f.run(t, "scan"); code != ExitOK {
				t.Fatalf("prior scan exited %d: %s", code, stderr)
			}
			sink := &watchSink{reports: make(chan watchReport, 64)}
			e := &env{opts: &globalOpts{format: "json"}, stdout: sink, stderr: io.Discard, lookup: config.MapLookup(f.env)}
			paths, err := e.resolvePaths()
			if err != nil {
				t.Fatal(err)
			}
			policy, err := e.loadPolicy(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			watcher := &chanWatcher{events: make(chan watchEvent)}
			opens := 0
			open := func() (eventWatcher, error) {
				opens++
				if reopenFails && opens > 1 {
					return nil, errors.New("reopen failed")
				}
				return watcher, nil
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- watchLoop(ctx, e, paths, policy, open, watchChurnInterval) }()
			deadline := time.After(30 * time.Second)
			for started := false; !started; {
				select {
				case report := <-sink.reports:
					started = report.Reason == "startup"
				case err := <-done:
					t.Fatalf("watch loop exited: %v", err)
				case <-deadline:
					t.Fatal("no startup report")
				}
			}
			if err := os.Remove(known); err != nil {
				t.Fatal(err)
			}
			// The deletion's event is lost in the overflow.
			watcher.events <- watchEvent{Overflow: true}
			reported := func(report watchReport) bool {
				if slices.ContainsFunc(report.Paths, func(g watchGuidance) bool { return g.Path == kept }) {
					t.Fatalf("overflow reported unchanged %s: %+v", kept, report.Paths)
				}
				return slices.ContainsFunc(report.Paths, func(g watchGuidance) bool { return g.Path == known && g.ObservedAbsent })
			}
			for {
				select {
				case report := <-sink.reports:
					if reported(report) {
						cancel()
						if err := <-done; (err != nil) != reopenFails {
							t.Fatalf("watch loop returned %v", err)
						}
						return
					}
				case err := <-done:
					// The final scan's report was written before the return.
					for len(sink.reports) != 0 {
						if reported(<-sink.reports) {
							if !reopenFails {
								t.Fatalf("watch loop exited: %v", err)
							}
							return
						}
					}
					t.Fatalf("watch loop exited (%v) without reporting %s", err, known)
				case <-deadline:
					t.Fatalf("deletion of %s, lost in an overflow, was never reported", known)
				}
			}
		})
	}
}

// A root moved aside whole and replaced gives no event per child. Each
// root's complete listing is compared with its baseline before replacing
// it, flagged or not, and completeness is judged per root (post-merge
// review of #320, P1s): a scan an event elsewhere triggers before the
// root's own event is read, and another root missing at startup or gone
// meanwhile, must not hide or downgrade the loss.
func TestWatchBaselineIsComparedPerRoot(t *testing.T) {
	for _, order := range []string{"scan before the root's own event", "other root missing at startup", "other root lost meanwhile"} {
		t.Run(order, func(t *testing.T) {
			f, root, _ := watchFixture(t)
			other := filepath.Join(f.home, "other")
			known := filepath.Join(root, "known")
			if err := os.Mkdir(known, 0700); err != nil {
				t.Fatal(err)
			}
			if order != "other root missing at startup" {
				if err := os.Mkdir(other, 0700); err != nil {
					t.Fatal(err)
				}
			}
			f.writePolicy(t, "roots:\n  - path: "+root+"\n  - path: "+other+"\ncollectors:\n  git: false\n  processes: false\n  services: false\nprevention:\n  min_free_percent: 0\n  min_free_bytes: 0\n")
			sink := &watchSink{reports: make(chan watchReport, 64)}
			e := &env{opts: &globalOpts{format: "json"}, stdout: sink, stderr: io.Discard, lookup: config.MapLookup(f.env)}
			paths, err := e.resolvePaths()
			if err != nil {
				t.Fatal(err)
			}
			policy, err := e.loadPolicy(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			watcher := &chanWatcher{events: make(chan watchEvent)}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				done <- watchLoop(ctx, e, paths, policy, func() (eventWatcher, error) { return watcher, nil }, watchChurnInterval)
			}()
			deadline := time.After(30 * time.Second)
			for started := false; !started; {
				select {
				case report := <-sink.reports:
					started = report.Reason == "startup"
				case err := <-done:
					t.Fatalf("watch loop exited: %v", err)
				case <-deadline:
					t.Fatal("no startup report")
				}
			}
			if err := os.Rename(root, root+".aside"); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(root, 0700); err != nil {
				t.Fatal(err)
			}
			switch order {
			case "scan before the root's own event":
				// Only the other root's event arrives before this scan.
				if err := os.Mkdir(filepath.Join(other, "x"), 0700); err != nil {
					t.Fatal(err)
				}
				watcher.events <- watchEvent{Root: other, Name: "x"}
			case "other root missing at startup":
				if err := os.Mkdir(other, 0700); err != nil {
					t.Fatal(err)
				}
				watcher.events <- watchEvent{Rescan: true, Rebound: []string{root}}
			case "other root lost meanwhile":
				if err := os.Remove(other); err != nil {
					t.Fatal(err)
				}
				watcher.events <- watchEvent{Rescan: true, Rebound: []string{root}}
			}
			for {
				select {
				case report := <-sink.reports:
					for _, g := range report.Paths {
						if g.Path != known {
							continue
						}
						if !g.ObservedAbsent || g.Unknown {
							t.Fatalf("%s reported as %+v, not observed absent", known, g)
						}
						cancel()
						if err := <-done; err != nil {
							t.Fatal(err)
						}
						return
					}
				case err := <-done:
					t.Fatalf("watch loop exited: %v", err)
				case <-deadline:
					t.Fatalf("%s, lost with its moved-aside root, was never reported", known)
				}
			}
		})
	}
}

// A root whose directory changes identity is reconciled whole: the names
// its old watch queued are dropped, and everything the root now holds is
// reported and settles. Probe from the #328 post-merge review: the root
// moved away and back (same directory, IN_MOVE_SELF), then an inventoried
// checkout replaced at the same name before the queue is read. The restored
// root's real events arrive on its unbound watch and are dropped; the
// reclone must still get its settled canonical-location guidance, as it did
// before #320.
func TestWatchReboundRootIsReconciledWhole(t *testing.T) {
	f, root, canonical := watchFixture(t)
	proj := filepath.Join(root, "proj")
	if output, err := exec.Command("git", "init", "-q", proj).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, output)
	}
	// A prior scan, so the path is inventoried and its reclone is not new.
	if _, stderr, code := f.run(t, "scan"); code != ExitOK {
		t.Fatalf("prior scan exited %d: %s", code, stderr)
	}
	sink := &watchSink{reports: make(chan watchReport, 64)}
	e := &env{opts: &globalOpts{format: "json"}, stdout: sink, stderr: io.Discard, lookup: config.MapLookup(f.env)}
	paths, err := e.resolvePaths()
	if err != nil {
		t.Fatal(err)
	}
	policy, err := e.loadPolicy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	gate := make(chan struct{})
	open := func() (eventWatcher, error) {
		w, err := openTopWatcher([]string{root, canonical})
		return &gatedWatcher{eventWatcher: w, gate: gate}, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- watchLoop(ctx, e, paths, policy, open, watchChurnInterval) }()
	deadline := time.After(30 * time.Second)
	for started := false; !started; {
		select {
		case report := <-sink.reports:
			started = report.Reason == "startup"
		case err := <-done:
			t.Fatalf("watch loop exited: %v", err)
		case <-deadline:
			t.Fatal("no startup report")
		}
	}
	aside := root + ".aside"
	for _, step := range [][2]string{{root, aside}, {aside, root}} {
		if err := os.Rename(step[0], step[1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.RemoveAll(proj); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command("git", "init", "-q", proj).CombinedOutput(); err != nil {
		t.Fatalf("reclone: %v %s", err, output)
	}
	close(gate)
	want := filepath.Join(canonical, "proj")
	for {
		select {
		case report := <-sink.reports:
			if report.Reason != "settled" {
				continue
			}
			for _, g := range report.Paths {
				if g.Path == proj && g.CanonicalLocation == want {
					cancel()
					if err := <-done; err != nil {
						t.Fatal(err)
					}
					return
				}
			}
		case err := <-done:
			t.Fatalf("watch loop exited: %v", err)
		case <-deadline:
			t.Fatalf("reclone of %s in a rebound root never got settled guidance", proj)
		}
	}
}

// A rebound root whose own listing is incomplete still reports the paths the
// scan positively found in it: completeness gates confirmed absence and the
// baseline, not presence. A root that stays over its listing budget would
// otherwise never get that guidance (#330 post-merge review). The prior
// scan lists both known names completely; the replacement adds a third, so
// its truncated listing keeps at least one known name, which is not new and
// so reported only by the rebound (#331 review).
func TestWatchPartiallyListedReboundRootReportsWhatItFound(t *testing.T) {
	f, root, _ := watchFixture(t)
	f.writePolicy(t, "roots:\n  - path: "+root+"\nlimits:\n  max_dir_entries: 2\ncollectors:\n  git: false\n  processes: false\n  services: false\nprevention:\n  min_free_percent: 0\n  min_free_bytes: 0\n")
	known := []string{filepath.Join(root, "a"), filepath.Join(root, "b")}
	for _, path := range known {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	// A prior scan, so the same names in the replacement are not new.
	if _, stderr, code := f.run(t, "scan"); code != ExitOK {
		t.Fatalf("prior scan exited %d: %s", code, stderr)
	}
	sink := &watchSink{reports: make(chan watchReport, 64)}
	e := &env{opts: &globalOpts{format: "json"}, stdout: sink, stderr: io.Discard, lookup: config.MapLookup(f.env)}
	paths, err := e.resolvePaths()
	if err != nil {
		t.Fatal(err)
	}
	policy, err := e.loadPolicy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	gate := make(chan struct{})
	open := func() (eventWatcher, error) {
		w, err := openTopWatcher([]string{root})
		return &gatedWatcher{eventWatcher: w, gate: gate}, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- watchLoop(ctx, e, paths, policy, open, watchChurnInterval) }()
	deadline := time.After(30 * time.Second)
	for started := false; !started; {
		select {
		case report := <-sink.reports:
			started = report.Reason == "startup"
		case err := <-done:
			t.Fatalf("watch loop exited: %v", err)
		case <-deadline:
			t.Fatal("no startup report")
		}
	}
	if err := os.Rename(root, root+".aside"); err != nil {
		t.Fatal(err)
	}
	for _, path := range append(known, filepath.Join(root, "c")) {
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	close(gate)
	for {
		select {
		case report := <-sink.reports:
			// Only a path the scan found is classified.
			if slices.ContainsFunc(report.Paths, func(g watchGuidance) bool {
				return slices.Contains(known, g.Path) && g.Class != "" && !g.New
			}) {
				cancel()
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				return
			}
		case err := <-done:
			t.Fatalf("watch loop exited: %v", err)
		case <-deadline:
			t.Fatalf("no known path found in the partially listed rebound root %s was reported", root)
		}
	}
}

// A rebound's report must not be spent before anything is observed, and an
// overflow must not hide a root replaced while events were lost (#331
// post-merge review), nor one whose move was decoded with the overflow or
// that was replaced while the watcher reopened (#332 post-merge review). In
// each, the replacement's path is inventoried by an earlier scan, so only
// the rebound reports it.
func TestWatchReboundReportSurvivesWhatCannotObserveIt(t *testing.T) {
	for _, order := range []string{"root missing at the rebound scan", "root replaced within an overflow",
		"root move decoded with the overflow", "root replaced while the watcher reopens"} {
		t.Run(order, func(t *testing.T) {
			f, root, _ := watchFixture(t)
			proj := filepath.Join(root, "proj")
			if err := os.Mkdir(proj, 0700); err != nil {
				t.Fatal(err)
			}
			if _, stderr, code := f.run(t, "scan"); code != ExitOK {
				t.Fatalf("prior scan exited %d: %s", code, stderr)
			}
			sink := &watchSink{reports: make(chan watchReport, 64)}
			e := &env{opts: &globalOpts{format: "json"}, stdout: sink, stderr: io.Discard, lookup: config.MapLookup(f.env)}
			paths, err := e.resolvePaths()
			if err != nil {
				t.Fatal(err)
			}
			policy, err := e.loadPolicy(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			replace := func() error {
				if err := os.Rename(root, root+".aside"); err != nil {
					return err
				}
				return os.MkdirAll(proj, 0700)
			}
			events := make(chan watchEvent)
			opens := 0
			open := func() (eventWatcher, error) {
				opens++
				switch {
				case order == "root move decoded with the overflow" && opens == 1:
					// The root's move is decoded, in the read that held the
					// overflow, and not yet returned in a Rescan.
					return &chanWatcher{events: events, rebound: []string{root}}, nil
				case order == "root replaced while the watcher reopens" && opens == 2:
					if err := replace(); err != nil {
						return nil, err
					}
				}
				// Like a real watcher, arm whatever the root names now.
				roots := map[string]os.FileInfo{}
				if info, err := os.Lstat(root); err == nil {
					roots[root] = info
				}
				return &chanWatcher{events: events, roots: roots}, nil
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- watchLoop(ctx, e, paths, policy, open, watchChurnInterval) }()
			deadline := time.After(30 * time.Second)
			next := func(what string) watchReport {
				select {
				case report := <-sink.reports:
					return report
				case err := <-done:
					t.Fatalf("watch loop exited: %v", err)
				case <-deadline:
					t.Fatalf("no %s report", what)
				}
				return watchReport{}
			}
			for next("startup").Reason != "startup" {
			}
			switch order {
			case "root missing at the rebound scan":
				if err := os.Rename(root, root+".aside"); err != nil {
					t.Fatal(err)
				}
				events <- watchEvent{Rescan: true, Rebound: []string{root}}
				for next("rebound").Reason != "change" {
				}
				if err := os.MkdirAll(proj, 0700); err != nil {
					t.Fatal(err)
				}
				// An ordinary scan inventories the replacement first.
				if _, stderr, code := f.run(t, "scan"); code != ExitOK {
					t.Fatalf("scan exited %d: %s", code, stderr)
				}
				events <- watchEvent{Rescan: true}
			case "root replaced while the watcher reopens":
				events <- watchEvent{Overflow: true}
			default:
				if err := replace(); err != nil {
					t.Fatal(err)
				}
				events <- watchEvent{Overflow: true}
			}
			for {
				report := next("replacement")
				if slices.ContainsFunc(report.Paths, func(g watchGuidance) bool { return g.Path == proj && g.Class != "" }) {
					cancel()
					if err := <-done; err != nil {
						t.Fatal(err)
					}
					return
				}
			}
		})
	}
}

func TestWatchGuidesCloneBuiltInsideRootAfterSettlement(t *testing.T) {
	f, root, canonical := watchFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sink := &watchSink{reports: make(chan watchReport, 16)}
	done := make(chan ExitCode, 1)
	go func() {
		done <- Run(ctx, Options{Args: []string{"watch"}, Stdout: sink, Stderr: io.Discard,
			Lookup: config.MapLookup(f.env)})
	}()
	nextWatchReport(t, sink.reports, "")
	clone := filepath.Join(root, "direct-clone")
	if err := os.Mkdir(clone, 0700); err != nil {
		t.Fatal(err)
	}
	nextWatchReport(t, sink.reports, clone) // initial directory can be incomplete
	if output, err := exec.Command("git", "init", "-q", clone).CombinedOutput(); err != nil {
		t.Fatalf("finish clone: %v %s", err, output)
	}
	for {
		report := nextWatchReport(t, sink.reports, clone)
		if report.Reason != "settled" {
			continue
		}
		guidance := guidanceFor(t, report, clone)
		if guidance.Class != "primary_project" || guidance.CanonicalLocation != filepath.Join(canonical, "direct-clone") {
			t.Fatalf("settled clone lacked guidance: %+v", guidance)
		}
		break
	}
	if _, err := os.Stat(clone); err != nil {
		t.Fatalf("watcher mutated clone: %v", err)
	}
	cancel()
	if code := <-done; code != ExitOK {
		t.Fatalf("watch stopped with exit %d", code)
	}
}

func TestWatchMetadataDoesNotAdvanceWeeklyDeepScan(t *testing.T) {
	f, root, _ := watchFixture(t)
	f.writePolicy(t, "roots:\n  - path: "+root+"\ncollectors:\n  deep_size: true\n  git: false\n  processes: false\n  services: false\nprevention:\n  min_free_percent: 0\n")
	var out bytes.Buffer
	e := &env{opts: &globalOpts{format: "json"}, stdout: &out, stderr: io.Discard, lookup: config.MapLookup(f.env)}
	paths, err := e.resolvePaths()
	if err != nil {
		t.Fatal(err)
	}
	policy, err := e.loadPolicy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := reconcileWatch(context.Background(), e, paths, policy, watchScan{reason: "startup", overflow: true}); err != nil {
		t.Fatal(err)
	}
	due, err := deepScanDue(context.Background(), paths.DatabaseFile, 7*24*time.Hour, time.Now().UTC())
	if err != nil || !due {
		t.Fatalf("watcher incorrectly satisfied the deep-scan schedule: due=%v err=%v", due, err)
	}
}

type scriptedWatcher struct {
	events []watchEvent
	before func()
	closed bool
}

func (w *scriptedWatcher) next(ctx context.Context) (watchEvent, error) {
	if len(w.events) == 0 {
		<-ctx.Done()
		return watchEvent{}, ctx.Err()
	}
	if w.before != nil {
		w.before()
		w.before = nil
	}
	event := w.events[0]
	w.events = w.events[1:]
	return event, nil
}
func (w *scriptedWatcher) close() error                { w.closed = true; return nil }
func (*scriptedWatcher) unwatched() []skippedRoot      { return nil }
func (*scriptedWatcher) armed() map[string]os.FileInfo { return nil }
func (*scriptedWatcher) takeRebound() []string         { return nil }
func (*scriptedWatcher) drain() []watchEvent           { return nil }

func TestWatchOverflowAndRestartReconcileMissedChanges(t *testing.T) {
	f, root, _ := watchFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	sink := &watchSink{reports: make(chan watchReport, 8)}
	e := &env{opts: &globalOpts{format: "json"}, stdout: sink, stderr: io.Discard, lookup: config.MapLookup(f.env)}
	paths, err := e.resolvePaths()
	if err != nil {
		t.Fatal(err)
	}
	policy, err := e.loadPolicy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	lost := filepath.Join(root, "created-during-loss")
	known := filepath.Join(root, "delivered-event")
	first := &scriptedWatcher{events: []watchEvent{
		{Root: root, Name: "delivered-event"}, {Overflow: true},
	}, before: func() {
		for _, path := range []string{known, lost} {
			if err := os.Mkdir(path, 0700); err != nil {
				t.Error(err)
			}
		}
	}}
	second := &scriptedWatcher{}
	opens := 0
	done := make(chan error, 1)
	go func() {
		done <- watchLoop(ctx, e, paths, policy, func() (eventWatcher, error) {
			opens++
			if opens == 1 {
				return first, nil
			}
			return second, nil
		}, watchChurnInterval)
	}()
	startup := nextWatchReport(t, sink.reports, "")
	var recovery watchReport
	select {
	case recovery = <-sink.reports:
	case err := <-done:
		t.Fatalf("watch loop exited before overflow recovery: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("overflow recovery did not complete")
	}
	if startup.ScanID == recovery.ScanID || !recovery.Reconciled || opens != 2 || !first.closed {
		t.Fatalf("overflow did not re-arm and rescan: startup=%+v recovery=%+v opens=%d", startup, recovery, opens)
	}
	if guidance := guidanceFor(t, recovery, lost); !guidance.New || guidance.ObservedAbsent {
		t.Fatalf("lost-window entry omitted from mixed overflow guidance: %+v", guidance)
	}
	if guidance := guidanceFor(t, recovery, known); !guidance.New || guidance.ObservedAbsent {
		t.Fatalf("delivered entry omitted from mixed overflow guidance: %+v", guidance)
	}
	cancel()
	assertInventoryPath(t, paths.DatabaseFile, recovery.ScanID, lost)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !second.closed {
		t.Fatal("re-armed watcher remained open")
	}
	// A restart performs another full scan even though no inotify event was
	// available for this change while the first watcher was stopped.
	missed := filepath.Join(root, "created-while-stopped")
	if err := os.Mkdir(missed, 0700); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	e.stdout = &out
	if err := reconcileWatch(context.Background(), e, paths, policy, watchScan{reason: "startup", overflow: true}); err != nil {
		t.Fatal(err)
	}
	var restart watchReport
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &restart); err != nil {
		t.Fatal(err)
	}
	if restart.Reason != "startup" || !restart.Reconciled || restart.ScanID == recovery.ScanID {
		t.Fatalf("restart did not reconcile a fresh snapshot: %+v", restart)
	}
	assertInventoryPath(t, paths.DatabaseFile, restart.ScanID, missed)
	if guidance := guidanceFor(t, restart, missed); !guidance.New || guidance.ObservedAbsent {
		t.Fatalf("missed new entry had no restart guidance: %+v", guidance)
	}
}

func assertInventoryPath(t *testing.T, database, scanID, path string) {
	t.Helper()
	ctx := context.Background()
	db, err := store.OpenReadOnly(ctx, database)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Read(ctx, func(tx *store.Tx) error {
		_, err := tx.Entry(ctx, scanID, path)
		return err
	}); err != nil {
		t.Fatalf("scan %s did not record %s: %v", scanID, path, err)
	}
}

// pulseWatcher lets the integration test drive distinct event bursts without
// waiting for a wall-clock debounce per event. The real watch loop, scan and
// store still run; only the event source's short burst wait is accelerated.
type pulseWatcher struct {
	events chan watchEvent
	ready  chan struct{}
}

func (w *pulseWatcher) next(ctx context.Context) (watchEvent, error) {
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < 200*time.Millisecond {
		return watchEvent{}, context.DeadlineExceeded
	}
	select {
	case w.ready <- struct{}{}:
	default:
	}
	select {
	case event := <-w.events:
		return event, nil
	case <-ctx.Done():
		return watchEvent{}, ctx.Err()
	}
}

func (*pulseWatcher) close() error                  { return nil }
func (*pulseWatcher) unwatched() []skippedRoot      { return nil }
func (*pulseWatcher) armed() map[string]os.FileInfo { return nil }
func (*pulseWatcher) takeRebound() []string         { return nil }
func (*pulseWatcher) drain() []watchEvent           { return nil }

func TestWatchBoundsProtectedChurnWithoutLosingRealDirectories(t *testing.T) {
	f, root, canonical := watchFixture(t)
	operational := filepath.Join(root, ".gitmoot")
	if err := os.Mkdir(operational, 0700); err != nil {
		t.Fatal(err)
	}
	f.writePolicy(t, "roots:\n  - path: "+root+"\n    max_depth: 1\n    report_only: true\n"+
		"protect:\n  paths:\n    - "+operational+"\n"+
		"canonical_roots:\n  - class: primary_project\n    path: "+canonical+"\n"+
		"collectors:\n  git: false\n  processes: false\n  services: false\n"+
		"prevention:\n  min_free_percent: 0\n  auto_expire: false\n"+
		"retention:\n  delete_enabled: false\n")
	sink := &watchSink{reports: make(chan watchReport, 64)}
	e := &env{opts: &globalOpts{format: "json"}, stdout: sink, stderr: io.Discard,
		lookup: config.MapLookup(f.env)}
	paths, err := e.resolvePaths()
	if err != nil {
		t.Fatal(err)
	}
	policy, err := e.loadPolicy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	watcher := &pulseWatcher{events: make(chan watchEvent), ready: make(chan struct{}, 1)}
	done := make(chan error, 1)
	go func() {
		done <- watchLoop(ctx, e, paths, policy, func() (eventWatcher, error) { return watcher, nil }, 800*time.Millisecond)
	}()
	startup := nextWatchReport(t, sink.reports, "")
	if startup.Reason != "startup" || !startup.Reconciled {
		t.Fatalf("initial inventory was not reconciled: %+v", startup)
	}
	send := func(name string) {
		t.Helper()
		select {
		case <-watcher.ready:
		case err := <-done:
			t.Fatalf("watch stopped before event: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("watch did not become ready")
		}
		select {
		case watcher.events <- watchEvent{Root: root, Name: name}:
		case <-time.After(5 * time.Second):
			t.Fatal("watch did not accept event")
		}
	}
	counts := func() (int, int) {
		t.Helper()
		db, err := store.OpenReadOnly(ctx, paths.DatabaseFile)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		scans, rows := 0, 0
		if err := db.Read(ctx, func(tx *store.Tx) error {
			all, err := tx.ListScans(ctx, 0)
			if err != nil {
				return err
			}
			scans = len(all)
			for _, scan := range all {
				rows += scan.EntryCount
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return scans, rows
	}
	assertProtected := func(scanID string) {
		t.Helper()
		db, err := store.OpenReadOnly(ctx, paths.DatabaseFile)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		protected := false
		if err := db.Read(ctx, func(tx *store.Tx) error {
			entry, err := tx.Entry(ctx, scanID, operational)
			if err == nil {
				protected = entry.Protected()
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if !protected {
			t.Fatalf("operational directory lost its safety protection in scan %s", scanID)
		}
	}
	assertProtected(startup.ScanID)
	start := time.Now()
	for i := range 8 {
		if err := os.WriteFile(filepath.Join(operational, "state"), []byte{byte(i)}, 0600); err != nil {
			t.Fatal(err)
		}
		send(".gitmoot")
	}
	// The next ready signal proves every prior burst was processed.
	select {
	case <-watcher.ready:
	case err := <-done:
		t.Fatalf("watch stopped after churn: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("watch did not drain churn")
	}
	// The watcher is already inside next: restore its readiness token so a
	// real event is delivered now, rather than waiting for the churn timer.
	watcher.ready <- struct{}{}
	scans, rows := counts()
	t.Logf("protected churn: 8 bursts in %s, persisted scans=%d inventory rows=%d", time.Since(start), scans, rows)
	if scans > 2 {
		t.Fatalf("protected operational churn amplified persisted scans: %d scans for 8 bursts", scans)
	}
	deferred := nextWatchReport(t, sink.reports, "")
	if deferred.Reason != "deferred" || !deferred.Incomplete || deferred.ScanID != "" ||
		deferred.NextReconcileAt == nil {
		t.Fatalf("suppressed inventory was not marked incomplete: %+v", deferred)
	}
	fresh := filepath.Join(root, "new-workspace")
	if err := os.Mkdir(fresh, 0700); err != nil {
		t.Fatal(err)
	}
	send("new-workspace")
	createdReport := nextWatchReport(t, sink.reports, fresh)
	if createdReport.DeferredEvents != 8 {
		t.Fatalf("real event did not immediately reconcile deferred churn: %+v", createdReport)
	}
	created := guidanceFor(t, createdReport, fresh)
	if !created.New {
		t.Fatalf("new workspace was suppressed behind churn: %+v", created)
	}
	if err := os.Remove(fresh); err != nil {
		t.Fatal(err)
	}
	send("new-workspace")
	removedReport := nextWatchReport(t, sink.reports, fresh)
	removed := guidanceFor(t, removedReport, fresh)
	if !removed.ObservedAbsent || removed.Unknown {
		t.Fatalf("removed workspace was not reconciled: %+v", removed)
	}
	scans, rows = counts()
	if scans != 3 {
		t.Fatalf("new and removed workspace did not each trigger a scan: %d", scans)
	}
	if err := os.WriteFile(filepath.Join(operational, "state"), []byte("again"), 0600); err != nil {
		t.Fatal(err)
	}
	send(".gitmoot")
	nextDeferred := nextWatchReport(t, sink.reports, "")
	if nextDeferred.Reason != "deferred" || !nextDeferred.Incomplete {
		t.Fatalf("second protected churn was not deferred: %+v", nextDeferred)
	}
	periodic := nextWatchReport(t, sink.reports, "")
	if periodic.Reason != "churn" || !periodic.Reconciled || periodic.DeferredEvents != 1 {
		t.Fatalf("deferred evidence was not reconciled at the bound: %+v", periodic)
	}
	assertProtected(periodic.ScanID)
	scans, rows = counts()
	t.Logf("churn plus two real changes: persisted scans=%d inventory rows=%d", scans, rows)
	if scans > 4 || rows > 8 {
		t.Fatalf("real events amplified or were not bounded: %d scans", scans)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("watch stopped with error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("watch did not stop on cancellation")
	}
}

// A daily cycle holds the scan lock through apply. The watcher must keep
// publishing fresh capacity samples meanwhile, even before its own startup
// reconcile can run (live 2026-11-02: a 12-minute cycle let the sample go
// stale and Gitmoot refused every new review on a measurement_unknown hold).
func TestWatchKeepsSamplingCapacityWhileTheScanLockIsHeld(t *testing.T) {
	f, root, _ := watchFixture(t)
	f.writePolicy(t, "roots:\n  - path: "+root+"\ncollectors:\n  git: false\n  processes: false\n  services: false\nprevention:\n  min_free_percent: 0\n  min_free_bytes: 0\n  capacity_interval: 1s\n  targets:\n    - path: "+root+"\n      target_free_bytes: 1\n      reserve_free_bytes: 0\n      recovery_margin_bytes: 0\n")
	sink := &watchSink{reports: make(chan watchReport, 32)}
	e := &env{opts: &globalOpts{format: "json"}, stdout: sink, stderr: io.Discard, lookup: config.MapLookup(f.env)}
	paths, err := e.resolvePaths()
	if err != nil {
		t.Fatal(err)
	}
	policy, err := e.loadPolicy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if out, stderr, code := f.run(t, "scan"); code != ExitOK {
		t.Fatalf("seed database: %d %s %s", code, out, stderr)
	}
	release, err := lockScan(context.Background(), paths.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- watchLoop(ctx, e, paths, policy, func() (eventWatcher, error) { return &scriptedWatcher{}, nil }, watchChurnInterval)
	}()
	var stamps []string
	deadline := time.After(6 * time.Second)
	for len(stamps) < 2 {
		select {
		case report := <-sink.reports:
			if report.Reason != "capacity" || report.Capacity == nil {
				t.Fatalf("report while the scan lock is held: %+v", report)
			}
			stamp := report.Capacity.SampledAt.String()
			if len(stamps) == 0 || stamps[len(stamps)-1] != stamp {
				stamps = append(stamps, stamp)
			}
		case err := <-done:
			t.Fatalf("watch loop exited: %v", err)
		case <-deadline:
			t.Fatalf("capacity sampling starved by the scan lock: %d fresh samples", len(stamps))
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// On a fresh installation the database does not exist yet. A cycle holding
// the scan lock must not make the watcher's first capacity sample fail; the
// watcher keeps running and publishes samples.
func TestWatchSamplesOnAFreshInstallWhileTheScanLockIsHeld(t *testing.T) {
	f, root, _ := watchFixture(t)
	f.writePolicy(t, "roots:\n  - path: "+root+"\ncollectors:\n  git: false\n  processes: false\n  services: false\nprevention:\n  min_free_percent: 0\n  min_free_bytes: 0\n  capacity_interval: 1s\n  targets:\n    - path: "+root+"\n      target_free_bytes: 1\n      reserve_free_bytes: 0\n      recovery_margin_bytes: 0\n")
	sink := &watchSink{reports: make(chan watchReport, 32)}
	e := &env{opts: &globalOpts{format: "json"}, stdout: sink, stderr: io.Discard, lookup: config.MapLookup(f.env)}
	paths, err := e.resolvePaths()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(paths.DatabaseFile); !os.IsNotExist(err) {
		t.Fatalf("fixture database already exists: %v", err)
	}
	policy, err := e.loadPolicy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	release, err := lockScan(context.Background(), paths.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- watchLoop(ctx, e, paths, policy, func() (eventWatcher, error) { return &scriptedWatcher{}, nil }, watchChurnInterval)
	}()
	select {
	case report := <-sink.reports:
		if report.Reason != "capacity" || report.Capacity == nil {
			t.Fatalf("unexpected report: %+v", report)
		}
	case err := <-done:
		t.Fatalf("watch loop exited on a fresh installation: %v", err)
	case <-time.After(6 * time.Second):
		t.Fatal("no capacity sample on a fresh installation")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// A normal shutdown (SIGTERM through signal.NotifyContext gives the context a
// cause other than context.Canceled) must end the watcher successfully.
func TestWatchShutdownWithACancellationCauseSucceeds(t *testing.T) {
	f, root, _ := watchFixture(t)
	f.writePolicy(t, "roots:\n  - path: "+root+"\ncollectors:\n  git: false\n  processes: false\n  services: false\nprevention:\n  min_free_percent: 0\n  min_free_bytes: 0\n  capacity_interval: 1s\n  targets:\n    - path: "+root+"\n      target_free_bytes: 1\n      reserve_free_bytes: 0\n      recovery_margin_bytes: 0\n")
	sink := &watchSink{reports: make(chan watchReport, 32)}
	e := &env{opts: &globalOpts{format: "json"}, stdout: sink, stderr: io.Discard, lookup: config.MapLookup(f.env)}
	paths, err := e.resolvePaths()
	if err != nil {
		t.Fatal(err)
	}
	policy, err := e.loadPolicy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- watchLoop(ctx, e, paths, policy, func() (eventWatcher, error) { return &scriptedWatcher{}, nil }, watchChurnInterval)
	}()
	select {
	case <-sink.reports:
	case err := <-done:
		t.Fatalf("watch loop exited early: %v", err)
	case <-time.After(6 * time.Second):
		t.Fatal("watcher produced no report")
	}
	cancel(errors.New("terminated signal received"))
	if err := <-done; err != nil {
		t.Fatalf("normal shutdown returned %v, want nil", err)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("no space left on device") }

// A sampler failure (here: the capacity report cannot be written) must end
// the watcher with that error, even while the startup reconcile waits on a
// scan lock held by a cycle, so systemd records and restarts it.
func TestWatchReturnsTheSamplerFailure(t *testing.T) {
	f, root, _ := watchFixture(t)
	f.writePolicy(t, "roots:\n  - path: "+root+"\ncollectors:\n  git: false\n  processes: false\n  services: false\nprevention:\n  min_free_percent: 0\n  min_free_bytes: 0\n  capacity_interval: 1s\n  targets:\n    - path: "+root+"\n      target_free_bytes: 1\n      reserve_free_bytes: 0\n      recovery_margin_bytes: 0\n")
	e := &env{opts: &globalOpts{format: "json"}, stdout: failingWriter{}, stderr: io.Discard, lookup: config.MapLookup(f.env)}
	paths, err := e.resolvePaths()
	if err != nil {
		t.Fatal(err)
	}
	policy, err := e.loadPolicy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	release, err := lockScan(context.Background(), paths.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	done := make(chan error, 1)
	go func() {
		done <- watchLoop(context.Background(), e, paths, policy, func() (eventWatcher, error) { return &scriptedWatcher{}, nil }, watchChurnInterval)
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "no space left on device") {
			t.Fatalf("sampler failure was not returned: %v", err)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("watcher kept running after its sampler failed")
	}
}

// A stop that arrives while a change reconcile is in flight (here: waiting
// for the scan lock a cycle holds) is a clean shutdown. Live 2026-11-03: a
// restart during a settle scan logged "store: begin transaction: context
// canceled" and systemd recorded the watcher as failed.
func TestWatchStopDuringReconcileSucceeds(t *testing.T) {
	f, root, _ := watchFixture(t)
	sink := &watchSink{reports: make(chan watchReport, 32)}
	e := &env{opts: &globalOpts{format: "json"}, stdout: sink, stderr: io.Discard, lookup: config.MapLookup(f.env)}
	paths, err := e.resolvePaths()
	if err != nil {
		t.Fatal(err)
	}
	policy, err := e.loadPolicy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "new-clone"), 0o700); err != nil {
		t.Fatal(err)
	}
	locked := make(chan func(), 1)
	watcher := &scriptedWatcher{
		events: []watchEvent{{Root: root, Name: "new-clone"}},
		before: func() {
			release, err := lockScan(context.Background(), paths.StateDir)
			if err != nil {
				t.Error(err)
				return
			}
			locked <- release
		},
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- watchLoop(ctx, e, paths, policy, func() (eventWatcher, error) { return watcher, nil }, watchChurnInterval)
	}()
	var release func()
	select {
	case release = <-locked:
	case err := <-done:
		t.Fatalf("watch loop exited before the change: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("startup reconcile never finished")
	}
	defer release()
	// The change reconcile is now waiting for the scan lock.
	time.Sleep(500 * time.Millisecond)
	cancel(errors.New("terminated signal received"))
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("stop during reconcile returned %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("watch loop did not stop")
	}
}

// Live 2026-11-04: sampling stalled 16 minutes while the watcher stayed up,
// then the exit blamed the scan ("context canceled"). With the database
// write-locked by another process, sampling cannot publish; once the newest
// sample expires the watcher must report capacity_stale and exit with that
// cause, so its supervisor restarts it.
func TestWatchExitsWhenItsCapacitySampleGoesStale(t *testing.T) {
	f, root, _ := watchFixture(t)
	f.writePolicy(t, "roots:\n  - path: "+root+"\ncollectors:\n  git: false\n  processes: false\n  services: false\nprevention:\n  min_free_percent: 0\n  min_free_bytes: 0\n  capacity_interval: 1s\n  targets:\n    - path: "+root+"\n      target_free_bytes: 1\n      reserve_free_bytes: 0\n      recovery_margin_bytes: 0\n")
	sink := &watchSink{reports: make(chan watchReport, 64)}
	e := &env{opts: &globalOpts{format: "json"}, stdout: sink, stderr: io.Discard, lookup: config.MapLookup(f.env)}
	paths, err := e.resolvePaths()
	if err != nil {
		t.Fatal(err)
	}
	policy, err := e.loadPolicy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if out, stderr, code := f.run(t, "scan"); code != ExitOK {
		t.Fatalf("seed database: %d %s %s", code, out, stderr)
	}
	done := make(chan error, 1)
	go func() {
		done <- watchLoop(context.Background(), e, paths, policy, func() (eventWatcher, error) { return &scriptedWatcher{}, nil }, watchChurnInterval)
	}()
	for first := false; !first; {
		select {
		case report := <-sink.reports:
			first = report.Reason == "capacity" && report.Capacity != nil
		case err := <-done:
			t.Fatalf("watch loop exited before sampling: %v", err)
		case <-time.After(6 * time.Second):
			t.Fatal("no first capacity sample")
		}
	}
	db, err := sql.Open("sqlite", paths.DatabaseFile)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	conn, err := db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// The sampler may be mid-write right now; wait for the lock rather than
	// failing on SQLITE_BUSY (CI flake on #157).
	if _, err := conn.ExecContext(context.Background(), "PRAGMA busy_timeout = 10000"); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(context.Background(), "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = conn.ExecContext(context.Background(), "ROLLBACK") }()
	staleReported := false
	deadline := time.After(15 * time.Second)
	for {
		select {
		case report := <-sink.reports:
			staleReported = staleReported || report.Reason == "capacity_stale"
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "capacity sample stale") {
				t.Fatalf("watcher did not exit on its stale sample: %v", err)
			}
			for drained := false; !drained; {
				select {
				case report := <-sink.reports:
					staleReported = staleReported || report.Reason == "capacity_stale"
				default:
					drained = true
				}
			}
			if !staleReported {
				t.Fatal("no capacity_stale report before exit")
			}
			return
		case <-deadline:
			t.Fatal("watcher kept running with a stale capacity sample")
		}
	}
}

// chanWatcher delivers events when the test sends them.
type chanWatcher struct {
	events chan watchEvent
	// roots is what armed reports: each root and the directory it armed.
	roots map[string]os.FileInfo
	// rebound is what takeRebound returns once.
	rebound []string
}

func (w *chanWatcher) next(ctx context.Context) (watchEvent, error) {
	select {
	case event := <-w.events:
		return event, nil
	case <-ctx.Done():
		return watchEvent{}, ctx.Err()
	}
}
func (w *chanWatcher) close() error                  { return nil }
func (*chanWatcher) unwatched() []skippedRoot        { return nil }
func (w *chanWatcher) armed() map[string]os.FileInfo { return w.roots }
func (w *chanWatcher) takeRebound() []string {
	rebound := w.rebound
	w.rebound = nil
	return rebound
}
func (*chanWatcher) drain() []watchEvent { return nil }

// Live 2026-11-05: one path rewritten every ~30 s triggered a full scan of
// every root each time and kept the watcher at 0.7 of a core. Changes inside
// watchChangeGap of the previous scan coalesce into one scan when it ends,
// and that scan still reports every changed path.
func TestWatchCoalescesChangesWithinTheGap(t *testing.T) {
	f, root, _ := watchFixture(t)
	saved := watchChangeGap
	watchChangeGap = 1500 * time.Millisecond
	defer func() { watchChangeGap = saved }()
	sink := &watchSink{reports: make(chan watchReport, 32)}
	e := &env{opts: &globalOpts{format: "json"}, stdout: sink, stderr: io.Discard, lookup: config.MapLookup(f.env)}
	paths, err := e.resolvePaths()
	if err != nil {
		t.Fatal(err)
	}
	policy, err := e.loadPolicy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	watcher := &chanWatcher{events: make(chan watchEvent)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- watchLoop(ctx, e, paths, policy, func() (eventWatcher, error) { return watcher, nil }, watchChurnInterval)
	}()
	waitFor := func(reason string) watchReport {
		t.Helper()
		deadline := time.After(20 * time.Second)
		for {
			select {
			case report := <-sink.reports:
				if report.Reason == reason {
					return report
				}
			case err := <-done:
				t.Fatalf("watch loop exited: %v", err)
			case <-deadline:
				t.Fatalf("no %s report", reason)
			}
		}
	}
	waitFor("startup")
	start := time.Now()
	names := []string{"a", "b", "c"}
	for _, name := range names {
		if err := os.Mkdir(filepath.Join(root, name), 0o700); err != nil {
			t.Fatal(err)
		}
		watcher.events <- watchEvent{Root: root, Name: name}
		time.Sleep(100 * time.Millisecond)
	}
	report := waitFor("change")
	if elapsed := time.Since(start); elapsed < time.Second {
		t.Fatalf("change scan ran %s after the first change, inside the gap", elapsed)
	}
	got := map[string]bool{}
	for _, guidance := range report.Paths {
		got[filepath.Base(guidance.Path)] = true
	}
	for _, name := range names {
		if !got[name] {
			t.Fatalf("coalesced scan did not report %s: %+v", name, report.Paths)
		}
	}
	select {
	case extra := <-sink.reports:
		if extra.Reason == "change" {
			t.Fatalf("three changes inside the gap produced more than one scan: %+v", extra)
		}
	case <-time.After(300 * time.Millisecond):
	}
}

// Review #160 P2 (issue #161): an overflow held back by watchChangeGap must
// not be lost to a settle scan that runs first. A directory created without
// its own event is discovered by that scan and must be reported.
func TestWatchSettleScanCarriesAPendingOverflow(t *testing.T) {
	f, root, _ := watchFixture(t)
	saved := watchChangeGap
	watchChangeGap = 3 * time.Second
	defer func() { watchChangeGap = saved }()
	sink := &watchSink{reports: make(chan watchReport, 64)}
	e := &env{opts: &globalOpts{format: "json"}, stdout: sink, stderr: io.Discard, lookup: config.MapLookup(f.env)}
	paths, err := e.resolvePaths()
	if err != nil {
		t.Fatal(err)
	}
	policy, err := e.loadPolicy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	watcher := &chanWatcher{events: make(chan watchEvent)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- watchLoop(ctx, e, paths, policy, func() (eventWatcher, error) { return watcher, nil }, watchChurnInterval)
	}()
	waitFor := func(reason string, within time.Duration) watchReport {
		t.Helper()
		deadline := time.After(within)
		for {
			select {
			case report := <-sink.reports:
				if report.Reason == reason {
					return report
				}
			case err := <-done:
				t.Fatalf("watch loop exited: %v", err)
			case <-deadline:
				t.Fatalf("no %s report", reason)
			}
		}
	}
	waitFor("startup", 20*time.Second)
	time.Sleep(watchChangeGap) // the next change scans at once
	if err := os.Mkdir(filepath.Join(root, "a"), 0o700); err != nil {
		t.Fatal(err)
	}
	watcher.events <- watchEvent{Root: root, Name: "a"}
	waitFor("change", 20*time.Second) // schedules a settle revisit of a in 2 s
	if err := os.Mkdir(filepath.Join(root, "b"), 0o700); err != nil {
		t.Fatal(err)
	}
	watcher.events <- watchEvent{Root: root, Overflow: true} // held back by the gap
	deadline := time.After(8 * time.Second)
	for {
		select {
		case report := <-sink.reports:
			for _, guidance := range report.Paths {
				if filepath.Base(guidance.Path) == "b" {
					return
				}
			}
		case err := <-done:
			t.Fatalf("watch loop exited: %v", err)
		case <-deadline:
			t.Fatal("directory b, found only through the held-back overflow, was never reported")
		}
	}
}

// Live 2026-11-05, after #162: a directory rewritten every ~30 s chained
// settle scans (165 in 2 h), because each settle ran 2 s after the scan
// before it. Settle revisits now wait out the gap like change scans, so a
// path touched without pause costs at most one full scan per gap.
func TestWatchBusyPathScansAtMostOncePerGap(t *testing.T) {
	f, root, _ := watchFixture(t)
	saved := watchChangeGap
	watchChangeGap = 4 * time.Second
	defer func() { watchChangeGap = saved }()
	sink := &watchSink{reports: make(chan watchReport, 128)}
	e := &env{opts: &globalOpts{format: "json"}, stdout: sink, stderr: io.Discard, lookup: config.MapLookup(f.env)}
	paths, err := e.resolvePaths()
	if err != nil {
		t.Fatal(err)
	}
	policy, err := e.loadPolicy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	watcher := &chanWatcher{events: make(chan watchEvent)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- watchLoop(ctx, e, paths, policy, func() (eventWatcher, error) { return watcher, nil }, watchChurnInterval)
	}()
	busy := filepath.Join(root, "busy")
	if err := os.Mkdir(busy, 0o700); err != nil {
		t.Fatal(err)
	}
	var scans []time.Time
	record := func(r watchReport) {
		if r.Reason == "change" || r.Reason == "settled" {
			scans = append(scans, time.Now())
		}
	}
	stop := time.Now().Add(9 * time.Second)
	for time.Now().Before(stop) {
		select {
		case watcher.events <- watchEvent{Root: root, Name: "busy"}:
		case err := <-done:
			t.Fatalf("watch loop exited: %v", err)
		case r := <-sink.reports:
			record(r)
			continue
		}
		drain := time.After(300 * time.Millisecond)
	wait:
		for {
			select {
			case r := <-sink.reports:
				record(r)
			case <-drain:
				break wait
			}
		}
	}
	// Scans end at least a gap apart; allow for report delivery jitter.
	for i := 1; i < len(scans); i++ {
		if d := scans[i].Sub(scans[i-1]); d < watchChangeGap-time.Second {
			t.Fatalf("full scans %s apart, inside the %s gap (%d scans)", d, watchChangeGap, len(scans))
		}
	}
	if len(scans) == 0 {
		t.Fatal("no full scans observed")
	}
}

// Issue #164: a directory created while another directory's settle revisit
// is pending is carried by that settle scan, and must still get its own
// revisit, so a clone finishing after it is reclassified.
func TestWatchDirectoryCarriedBySettleStillGetsItsRevisit(t *testing.T) {
	f, root, _ := watchFixture(t)
	saved := watchChangeGap
	watchChangeGap = 3 * time.Second
	defer func() { watchChangeGap = saved }()
	sink := &watchSink{reports: make(chan watchReport, 64)}
	e := &env{opts: &globalOpts{format: "json"}, stdout: sink, stderr: io.Discard, lookup: config.MapLookup(f.env)}
	paths, err := e.resolvePaths()
	if err != nil {
		t.Fatal(err)
	}
	policy, err := e.loadPolicy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	watcher := &chanWatcher{events: make(chan watchEvent)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	start := time.Now()
	go func() {
		done <- watchLoop(ctx, e, paths, policy, func() (eventWatcher, error) { return watcher, nil }, watchChurnInterval)
	}()
	lists := func(r watchReport, name string) bool {
		for _, g := range r.Paths {
			if filepath.Base(g.Path) == name {
				return true
			}
		}
		return false
	}
	next := func(within time.Duration, match func(watchReport) bool) (watchReport, bool) {
		deadline := time.After(within)
		for {
			select {
			case r := <-sink.reports:
				if match(r) {
					return r, true
				}
			case err := <-done:
				t.Fatalf("watch loop exited: %v", err)
			case <-deadline:
				return watchReport{}, false
			}
		}
	}
	if _, ok := next(20*time.Second, func(r watchReport) bool { return r.Reason == "startup" }); !ok {
		t.Fatal("no startup report")
	}
	// The first change after the gap since startup scans at once and
	// schedules a's settle revisit.
	time.Sleep(time.Until(start.Add(watchChangeGap)))
	if err := os.Mkdir(filepath.Join(root, "a"), 0o700); err != nil {
		t.Fatal(err)
	}
	watcher.events <- watchEvent{Root: root, Name: "a"}
	if _, ok := next(10*time.Second, func(r watchReport) bool { return r.Reason == "change" }); !ok {
		t.Fatal("no change scan for a")
	}
	// b appears inside the gap, before a's settle: held back, then carried.
	if err := os.Mkdir(filepath.Join(root, "b"), 0o700); err != nil {
		t.Fatal(err)
	}
	watcher.events <- watchEvent{Root: root, Name: "b"}
	if _, ok := next(10*time.Second, func(r watchReport) bool { return r.Reason == "settled" && lists(r, "b") }); !ok {
		t.Fatal("a's settle scan did not carry b")
	}
	if _, ok := next(10*time.Second, func(r watchReport) bool { return lists(r, "b") }); !ok {
		t.Fatal("b, first carried by a's settle scan, never got its own revisit")
	}
}

// Live 2026-12-06: each change scan scheduled a settle scan two seconds
// later, so a 5-minute gap still ran ~14.5 full scans an hour (~60
// CPU-seconds each). A settle revisit is a full scan and waits out the gap
// from the scan before it.
func TestWatchSettleRevisitWaitsOutTheGap(t *testing.T) {
	f, root, _ := watchFixture(t)
	saved := watchChangeGap
	watchChangeGap = 5 * time.Second
	defer func() { watchChangeGap = saved }()
	sink := &watchSink{reports: make(chan watchReport, 64)}
	e := &env{opts: &globalOpts{format: "json"}, stdout: sink, stderr: io.Discard, lookup: config.MapLookup(f.env)}
	paths, err := e.resolvePaths()
	if err != nil {
		t.Fatal(err)
	}
	policy, err := e.loadPolicy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	watcher := &chanWatcher{events: make(chan watchEvent)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- watchLoop(ctx, e, paths, policy, func() (eventWatcher, error) { return watcher, nil }, watchChurnInterval)
	}()
	next := func(within time.Duration) (watchReport, bool) {
		deadline := time.After(within)
		for {
			select {
			case r := <-sink.reports:
				if r.ScanID != "" {
					return r, true
				}
			case err := <-done:
				t.Fatalf("watch loop exited: %v", err)
			case <-deadline:
				return watchReport{}, false
			}
		}
	}
	if r, ok := next(20 * time.Second); !ok || r.Reason != "startup" {
		t.Fatalf("no startup scan: %+v", r)
	}
	if err := os.Mkdir(filepath.Join(root, "a"), 0o700); err != nil {
		t.Fatal(err)
	}
	watcher.events <- watchEvent{Root: root, Name: "a"}
	if r, ok := next(20 * time.Second); !ok || r.Reason != "change" {
		t.Fatalf("no change scan for a: %+v", r)
	}
	changed := time.Now()
	r, ok := next(20 * time.Second)
	if !ok {
		t.Fatal("a never got its settle revisit")
	}
	if elapsed := time.Since(changed); elapsed < 4*time.Second {
		t.Fatalf("%s scan ran %s after the change scan, inside the gap", r.Reason, elapsed)
	}
	if r.Reason != "settled" || len(r.Paths) == 0 || filepath.Base(r.Paths[0].Path) != "a" {
		t.Fatalf("revisit did not report a: %+v", r)
	}
}

// Review of #298 (P1): a directory replaced at the same path while its
// revisit is pending is carried by that settle scan, possibly before its
// .git exists. The replacement is a new clone and gets its own revisit; the
// old directory's revisit must not use it up.
func TestWatchReplacementDuringPendingSettleGetsItsOwnRevisit(t *testing.T) {
	f, root, _ := watchFixture(t)
	saved := watchChangeGap
	watchChangeGap = 3 * time.Second
	defer func() { watchChangeGap = saved }()
	sink := &watchSink{reports: make(chan watchReport, 64)}
	e := &env{opts: &globalOpts{format: "json"}, stdout: sink, stderr: io.Discard, lookup: config.MapLookup(f.env)}
	paths, err := e.resolvePaths()
	if err != nil {
		t.Fatal(err)
	}
	policy, err := e.loadPolicy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	watcher := &chanWatcher{events: make(chan watchEvent)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- watchLoop(ctx, e, paths, policy, func() (eventWatcher, error) { return watcher, nil }, watchChurnInterval)
	}()
	next := func(within time.Duration, match func(watchReport) bool) (watchReport, bool) {
		deadline := time.After(within)
		for {
			select {
			case r := <-sink.reports:
				if match(r) {
					return r, true
				}
			case err := <-done:
				t.Fatalf("watch loop exited: %v", err)
			case <-deadline:
				return watchReport{}, false
			}
		}
	}
	settledA := func(r watchReport) bool {
		if r.Reason != "settled" {
			return false
		}
		for _, g := range r.Paths {
			if filepath.Base(g.Path) == "a" {
				return true
			}
		}
		return false
	}
	if _, ok := next(20*time.Second, func(r watchReport) bool { return r.Reason == "startup" }); !ok {
		t.Fatal("no startup report")
	}
	a := filepath.Join(root, "a")
	if err := os.Mkdir(a, 0o700); err != nil {
		t.Fatal(err)
	}
	watcher.events <- watchEvent{Root: root, Name: "a"}
	if _, ok := next(20*time.Second, func(r watchReport) bool { return r.Reason == "change" }); !ok {
		t.Fatal("no change scan for a")
	}
	// The report is written before the scan schedules a's revisit. An
	// empty event is received only once the loop waits again, so it marks
	// that the revisit is scheduled.
	watcher.events <- watchEvent{Root: root}
	// Delete and recreate a before a's revisit runs; the new directory may
	// reuse the old inode, so nothing but the change itself marks it.
	if err := os.Remove(a); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(a, 0o700); err != nil {
		t.Fatal(err)
	}
	watcher.events <- watchEvent{Root: root, Name: "a"}
	if _, ok := next(10*time.Second, settledA); !ok {
		t.Fatal("a's revisit never ran")
	}
	if _, ok := next(10*time.Second, settledA); !ok {
		t.Fatal("the replacement of a, carried by the old directory's revisit, never got its own")
	}
}

type overflowHookWatcher struct {
	*topWatcher
	trigger chan func()
}

func (w *overflowHookWatcher) next(ctx context.Context) (watchEvent, error) {
	select {
	case fn := <-w.trigger:
		fn()
		return watchEvent{Overflow: true}, nil
	default:
	}
	return w.topWatcher.next(ctx)
}

func TestWatchOverflowDrainsPostMarkerNames(t *testing.T) {
	f, root, _ := watchFixture(t)
	kept := filepath.Join(root, "kept")
	if err := os.Mkdir(kept, 0o700); err != nil {
		t.Fatal(err)
	}
	sink := &watchSink{reports: make(chan watchReport, 16)}
	e := &env{opts: &globalOpts{format: "json"}, stdout: sink, stderr: io.Discard, lookup: config.MapLookup(f.env)}
	paths, err := e.resolvePaths()
	if err != nil {
		t.Fatal(err)
	}
	policy, err := e.loadPolicy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	trigger := make(chan func(), 1)
	opens := 0
	open := func() (eventWatcher, error) {
		opens++
		w, err := openTopWatcher([]string{root})
		if err != nil {
			return nil, err
		}
		if opens == 1 {
			return &overflowHookWatcher{topWatcher: w, trigger: trigger}, nil
		}
		return w, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- watchLoop(ctx, e, paths, policy, open, watchChurnInterval) }()
	deadline := time.After(30 * time.Second)
	next := func(what string) watchReport {
		select {
		case report := <-sink.reports:
			return report
		case err := <-done:
			t.Fatalf("watch loop exited: %v", err)
		case <-deadline:
			t.Fatalf("no %s report", what)
		}
		return watchReport{}
	}
	for next("startup").Reason != "startup" {
	}
	postMarker := filepath.Join(root, "post-marker")
	trigger <- func() {
		// Queue a transient create/delete pair in the real kernel inotify fd
		// right as the overflow marker is delivered.
		if err := os.Mkdir(postMarker, 0o700); err != nil {
			t.Errorf("mkdir post-marker: %v", err)
		}
		if err := os.Remove(postMarker); err != nil {
			t.Errorf("remove post-marker: %v", err)
		}
	}
	// Wake next() so it sees the trigger.
	preMarker := filepath.Join(root, "pre-marker")
	if err := os.WriteFile(preMarker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(preMarker); err != nil {
		t.Fatal(err)
	}
	report := next("overflow recovery")
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	var sawPost, sawKept bool
	for _, g := range report.Paths {
		if g.Path == postMarker && g.ObservedAbsent {
			sawPost = true
		}
		if g.Path == kept {
			sawKept = true
		}
	}
	if !sawPost {
		t.Fatalf("post-marker transient path lost across overflow drain: %+v", report.Paths)
	}
	if sawKept {
		t.Fatalf("unchanged path %s spuriously reported: %+v", kept, report.Paths)
	}
}

// #334: a root moved aside when overflow recovery reopens the watcher is
// skipped by openTopWatcher. Even if the same directory returns before
// markReplaced runs, the reopen-time missing observation must stay a rebound.
func TestWatchOverflowPreservesReopenMissingRoot(t *testing.T) {
	for _, tc := range []struct {
		name           string
		hideDuringOpen bool
		wantProj       bool
	}{
		{name: "missing_at_reopen_then_restored", hideDuringOpen: true, wantProj: true},
		{name: "present_at_reopen", hideDuringOpen: false, wantProj: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, root, _ := watchFixture(t)
			proj := filepath.Join(root, "proj")
			if err := os.Mkdir(proj, 0o700); err != nil {
				t.Fatal(err)
			}
			if _, stderr, code := f.run(t, "scan"); code != ExitOK {
				t.Fatalf("prior scan exited %d: %s", code, stderr)
			}
			sink := &watchSink{reports: make(chan watchReport, 16)}
			e := &env{opts: &globalOpts{format: "json"}, stdout: sink, stderr: io.Discard, lookup: config.MapLookup(f.env)}
			paths, err := e.resolvePaths()
			if err != nil {
				t.Fatal(err)
			}
			policy, err := e.loadPolicy(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			events := make(chan watchEvent)
			opens := 0
			open := func() (eventWatcher, error) {
				opens++
				if opens == 1 {
					info, err := os.Lstat(root)
					if err != nil {
						return nil, err
					}
					return &chanWatcher{events: events, roots: map[string]os.FileInfo{root: info}}, nil
				}
				if tc.hideDuringOpen {
					aside := root + ".aside"
					if err := os.Rename(root, aside); err != nil {
						return nil, err
					}
					w, err := openTopWatcher([]string{root})
					if restoreErr := os.Rename(aside, root); restoreErr != nil {
						if w != nil {
							_ = w.close()
						}
						return nil, restoreErr
					}
					return w, err
				}
				return openTopWatcher([]string{root})
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- watchLoop(ctx, e, paths, policy, open, watchChurnInterval) }()
			deadline := time.After(30 * time.Second)
			next := func(what string) watchReport {
				select {
				case report := <-sink.reports:
					return report
				case err := <-done:
					t.Fatalf("watch loop exited: %v", err)
				case <-deadline:
					t.Fatalf("no %s report", what)
				}
				return watchReport{}
			}
			for next("startup").Reason != "startup" {
			}
			events <- watchEvent{Overflow: true}
			report := next("overflow recovery")
			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			gotProj := slices.ContainsFunc(report.Paths, func(g watchGuidance) bool { return g.Path == proj && g.Class != "" })
			if gotProj != tc.wantProj {
				t.Fatalf("proj reported = %v, want %v: %+v", gotProj, tc.wantProj, report.Paths)
			}
		})
	}
}
