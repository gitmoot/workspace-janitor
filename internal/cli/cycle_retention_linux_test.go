//go:build linux

package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gitmoot/workspace-janitor/internal/config"
	"github.com/gitmoot/workspace-janitor/internal/core"
	"github.com/gitmoot/workspace-janitor/internal/store"
)

// quarantinedCache quarantines root/cache (one 0600 payload file in a 0700
// directory) under a policy with automatic expiry and no restore window, and
// returns its receipt and the systemd unit directory the service collector
// reads.
func quarantinedCache(t *testing.T, f *fixture) (cache, units string, receipt core.CleanupItem) {
	t.Helper()
	root := filepath.Join(f.home, "workspace")
	cache = filepath.Join(root, "cache")
	proc := filepath.Join(f.home, "empty-proc")
	units = filepath.Join(f.home, "systemd")
	for _, path := range []string{cache, proc, units} {
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(cache, "payload"), []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	f.writePolicy(t, "roots:\n  - path: "+root+"\ncollectors:\n  git: false\n  processes: false\n  services: true\n  proc_root: "+proc+"\n  systemd_dirs:\n    - "+units+"\n  cron_paths: []\n  pm2_dumps: []\ncaches:\n  - name: fixture-cache\n    path: "+cache+"\n    action: quarantine\n    retention: none\nretention:\n  delete_enabled: true\nprevention:\n  auto_expire: true\n  min_free_percent: 0\n")
	if _, stderr, code := f.run(t, "scan"); code != ExitOK {
		t.Fatalf("scan: %s", stderr)
	}
	out, stderr, code := f.run(t, "--format", "json", "plan", "--no-jev")
	var doc struct {
		Data struct {
			Plan core.Plan `json:"plan"`
		} `json:"data"`
	}
	if code != ExitOK || json.Unmarshal([]byte(out), &doc) != nil {
		t.Fatalf("plan: %d %s %s", code, stderr, out)
	}
	var chosen core.Action
	for _, candidate := range doc.Data.Plan.Actions {
		if candidate.Path == cache {
			chosen = candidate
			break
		}
	}
	if chosen.Kind != core.ActionQuarantine {
		t.Fatalf("cache action: %+v", chosen)
	}
	if _, stderr, code := f.run(t, "plan", "--plan", doc.Data.Plan.ID, "--approve", chosen.ID, "--no-jev"); code != ExitOK {
		t.Fatalf("approve: %s", stderr)
	}
	if _, stderr, code := f.run(t, "apply", "--quarantine", "--action", chosen.ID, "--confirm", "--dry-run=false"); code != ExitOK {
		t.Fatalf("quarantine: %s", stderr)
	}
	paths, err := config.ResolvePaths(config.MapLookup(f.env), config.Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	db, err := store.OpenExisting(ctx, paths.DatabaseFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Read(ctx, func(tx *store.Tx) error {
		items, err := tx.PendingCleanupItems(ctx)
		if err == nil && len(items) != 1 {
			t.Fatalf("expected one receipt, got %d", len(items))
		}
		if err == nil {
			receipt = items[0]
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	db.Close()
	return cache, units, receipt
}

func appendPolicy(t *testing.T, f *fixture, extra string) {
	t.Helper()
	policyFile := filepath.Join(f.home, ".config", config.AppName, "policy.yaml")
	document, err := os.ReadFile(policyFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(policyFile, append(document, []byte(extra)...), 0o600); err != nil {
		t.Fatal(err)
	}
}

// hetzner2 2026-12-21: the policy protects /root/.local, which holds the
// janitor's own state and quarantine directories. The quarantined copy was
// judged against that ancestor, so every expiry was refused as
// policy_protected and no receipt could ever be deleted. A protected
// ancestor of the janitor's own directories does not protect its receipts;
// the original path is still judged against the full policy.
func TestExpiryIgnoresAProtectedAncestorOfTheQuarantine(t *testing.T) {
	f := newFixture(t)
	_, _, receipt := quarantinedCache(t, f)
	paths, err := config.ResolvePaths(config.MapLookup(f.env), config.Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	ancestor := filepath.Dir(paths.StateDir)
	if !strings.HasPrefix(receipt.Destination, ancestor+string(filepath.Separator)) ||
		strings.HasPrefix(receipt.Source, ancestor+string(filepath.Separator)) {
		t.Fatalf("fixture: %s must hold the receipt %s and not the original %s", ancestor, receipt.Destination, receipt.Source)
	}
	appendPolicy(t, f, "protect:\n  paths:\n    - "+ancestor+"\n")
	if _, stderr, code := f.run(t, "apply", "--expire", "--cleanup", receipt.CleanupID, "--confirm", "--dry-run=false"); code != ExitOK {
		t.Fatalf("expiry refused under a protected ancestor of the quarantine: %s", stderr)
	}
	if _, err := os.Lstat(receipt.Destination); !os.IsNotExist(err) {
		t.Fatalf("expired receipt remains: %v", err)
	}
}

// The same ancestor rule must not unprotect the original path: a receipt
// whose original location is protected is still refused, including when one
// protected location contains both the original and the quarantine directory
// (#347).
func TestExpiryStillRefusesAProtectedOriginal(t *testing.T) {
	for _, tc := range []struct {
		name      string
		protected func(f *fixture, cache string) string
		shared    bool
	}{
		{name: "original_parent", protected: func(_ *fixture, cache string) string { return filepath.Dir(cache) }},
		{name: "shared_ancestor_of_original_and_quarantine", protected: func(f *fixture, _ string) string { return f.home }, shared: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			cache, _, receipt := quarantinedCache(t, f)
			dir := tc.protected(f, cache)
			if tc.shared && (!core.PathWithin(receipt.Destination, dir) || !core.PathWithin(receipt.Source, dir)) {
				t.Fatalf("fixture: %s must contain both receipt %s and original %s", dir, receipt.Destination, receipt.Source)
			}
			appendPolicy(t, f, "protect:\n  paths:\n    - "+dir+"\n")
			_, stderr, code := f.run(t, "apply", "--expire", "--cleanup", receipt.CleanupID, "--confirm", "--dry-run=false")
			if code == ExitOK || !strings.Contains(stderr, "protected") {
				t.Fatalf("expiry of a receipt whose original is protected: code %d %s", code, stderr)
			}
			if _, err := os.Lstat(receipt.Destination); err != nil {
				t.Fatalf("receipt of a protected original was deleted: %v", err)
			}
		})
	}
}

func TestScheduledExpiryRechecksOriginalReferences(t *testing.T) {
	f := newFixture(t)
	cache, units, receipt := quarantinedCache(t, f)
	unit := filepath.Join(units, "active.service")
	if err := os.WriteFile(unit, []byte("[Service]\nWorkingDirectory="+cache+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	refusedOut, stderr, code := f.run(t, "cycle")
	if code != ExitOK {
		t.Fatalf("a refused expiry alone failed the cycle: %s", stderr)
	}
	// The refusal is reported with the rest of the cycle report (live
	// 2026-11-04: a nightly refusal hid every cache trim).
	var refused cycleReport
	if err := json.Unmarshal([]byte(refusedOut), &refused); err != nil || refused.Expiry != "checked" || refused.ScanID == "" || !strings.Contains(refused.ExpiryReport, "refused") {
		t.Fatalf("refused cycle lost its report: %+v %v %q", refused, err, refusedOut)
	}
	if _, err := os.Stat(receipt.Destination); err != nil {
		t.Fatalf("protected receipt was deleted: %v", err)
	}
	if err := os.Remove(unit); err != nil {
		t.Fatal(err)
	}
	out, stderr, code := f.run(t, "cycle")
	if code != ExitOK {
		t.Fatalf("expiry did not recover after reference removal: %s", stderr)
	}
	var cycle cycleReport
	if err := json.Unmarshal([]byte(out), &cycle); err != nil || cycle.Expiry != "checked" || cycle.ExpiryReport == "" {
		t.Fatalf("scheduled expiry lost its single structured outcome: %+v %v %q", cycle, err, out)
	}
	if _, err := os.Lstat(receipt.Destination); !os.IsNotExist(err) {
		t.Fatalf("expired receipt remains: %v", err)
	}
}

// A refused item is not a failure (live 2026-11-18: /root/efm-text-cache,
// now used by a stagehand pipeline, failed every nightly cycle): a cycle
// whose only problem is a refusal reports it and exits 0, while a real
// failure in a cycle with the same refusal still exits non-zero.
func TestCycleRefusalAloneSucceedsButFailureStillFails(t *testing.T) {
	f := newFixture(t)
	cache, units, receipt := quarantinedCache(t, f)
	if err := os.WriteFile(filepath.Join(units, "active.service"), []byte("[Service]\nWorkingDirectory="+cache+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	decode := func(out string) []string {
		t.Helper()
		var report struct {
			Refusals []string `json:"refusals"`
		}
		if err := json.Unmarshal([]byte(out), &report); err != nil {
			t.Fatalf("cycle report: %v %q", err, out)
		}
		return report.Refusals
	}
	out, stderr, code := f.run(t, "cycle")
	if code != ExitOK {
		t.Fatalf("refusal-only cycle exited %d: %s", code, stderr)
	}
	if refusals := decode(out); len(refusals) != 1 || !strings.Contains(refusals[0], "new protected references") {
		t.Fatalf("refusal not reported: %q", refusals)
	}
	if _, err := os.Stat(receipt.Destination); err != nil {
		t.Fatalf("refused receipt was deleted: %v", err)
	}

	// The same refusal next to a failed trim command: the failure counts.
	policy := filepath.Join(f.home, ".config", config.AppName, "policy.yaml")
	document, err := os.ReadFile(policy)
	if err != nil {
		t.Fatal(err)
	}
	goCache := filepath.Join(f.home, "go-build")
	failing := filepath.Join(f.home, "go")
	if err := os.WriteFile(filepath.Join(f.home, "go"), []byte("#!/bin/sh\nexit 3\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(goCache, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(goCache, "obj"), make([]byte, 1<<20), 0600); err != nil {
		t.Fatal(err)
	}
	f.writePolicy(t, string(document)+"  cache_trims:\n    - kind: go-build\n      path: "+goCache+"\n      binary: "+failing+"\n      max_bytes: 65536\n")
	out, _, code = f.run(t, "cycle")
	if code == ExitOK {
		t.Fatalf("a failed trim command no longer fails the cycle: %s", out)
	}
	if refusals := decode(out); len(refusals) != 1 {
		t.Fatalf("refusal not reported next to the failure: %q", refusals)
	}
}

// sandboxd-*-omp (live 2026-11-08): a quarantined directory was put back at
// its original path byte for byte, and a service then named it. Expiry
// refused the redundant quarantined copy every night ("original source has
// new protected references"), failing the cycle. An identical original
// supersedes the copy: the cycle removes only the copy, leaves the original
// alone and succeeds.
func TestScheduledExpiryRemovesCopySupersededByIdenticalOriginal(t *testing.T) {
	f := newFixture(t)
	cache, units, receipt := quarantinedCache(t, f)
	if err := os.Mkdir(cache, 0700); err != nil {
		t.Fatal(err)
	}
	payload := filepath.Join(cache, "payload")
	if err := os.WriteFile(payload, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(units, "active.service"), []byte("[Service]\nWorkingDirectory="+cache+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Lstat(payload)
	if err != nil {
		t.Fatal(err)
	}
	out, stderr, code := f.run(t, "cycle")
	var cycle cycleReport
	if code != ExitOK || json.Unmarshal([]byte(out), &cycle) != nil || cycle.Expiry != "checked" {
		t.Fatalf("cycle: exit=%d %s %s", code, stderr, out)
	}
	if !strings.Contains(cycle.ExpiryReport, "(superseded_by_original)") || strings.Contains(cycle.ExpiryReport, "refused") {
		t.Fatalf("expiry report: %q", cycle.ExpiryReport)
	}
	if _, err := os.Lstat(receipt.Destination); !os.IsNotExist(err) {
		t.Fatalf("superseded copy remains: %v", err)
	}
	after, err := os.Lstat(payload)
	if err != nil || !os.SameFile(before, after) || !after.ModTime().Equal(before.ModTime()) {
		t.Fatalf("original was touched: %v", err)
	}
	if raw, err := os.ReadFile(payload); err != nil || string(raw) != "fixture" {
		t.Fatalf("original content: %q %v", raw, err)
	}
	// The receipt is settled: the next cycle has nothing left to refuse.
	if _, stderr, code := f.run(t, "cycle"); code != ExitOK {
		t.Fatalf("second cycle: exit=%d %s", code, stderr)
	}
}

// With auto_quarantine and auto_expire, the daily cycle frees space on its
// own: a regenerable cache with no restore window is moved and deleted in
// one run, while a referenced cache and an unclassified directory stay.
func TestScheduledCycleQuarantinesAndExpiresWithoutOperator(t *testing.T) {
	f := newFixture(t)
	root := filepath.Join(f.home, "workspace")
	cache := filepath.Join(root, "build-cache")
	inUse := filepath.Join(root, "service-cache")
	mystery := filepath.Join(root, "mystery")
	proc := filepath.Join(f.home, "empty-proc")
	units := filepath.Join(f.home, "systemd")
	for _, path := range []string{cache, inUse, mystery, proc, units} {
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, dir := range []string{cache, inUse, mystery} {
		if err := os.WriteFile(filepath.Join(dir, "payload"), []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(units, "live.service"), []byte("[Service]\nWorkingDirectory="+inUse+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	f.writePolicy(t, "roots:\n  - path: "+root+"\ncollectors:\n  git: false\n  processes: false\n  services: true\n  proc_root: "+proc+"\n  systemd_dirs:\n    - "+units+"\n  cron_paths: []\n  pm2_dumps: []\n"+
		"caches:\n  - name: build\n    path: "+cache+"\n    action: quarantine\n    retention: none\n  - name: service\n    path: "+inUse+"\n    action: quarantine\n    retention: none\n"+
		"retention:\n  delete_enabled: true\nprevention:\n  auto_quarantine: true\n  auto_expire: true\n  min_free_percent: 0\n")

	out, stderr, code := f.run(t, "cycle")
	if code != ExitOK {
		t.Fatalf("cycle: %d %s %s", code, stderr, out)
	}
	var cycle cycleReport
	if err := json.Unmarshal([]byte(out), &cycle); err != nil || cycle.Quarantine != "applied" || cycle.Expiry != "checked" {
		t.Fatalf("cycle report = %+v %v %q", cycle, err, out)
	}
	if _, err := os.Lstat(cache); !os.IsNotExist(err) {
		t.Fatalf("regenerable cache was not removed: %v", err)
	}
	for _, kept := range []string{inUse, mystery} {
		if raw, err := os.ReadFile(filepath.Join(kept, "payload")); err != nil || string(raw) != "fixture" {
			t.Fatalf("%s was touched: %q %v", kept, raw, err)
		}
	}
	paths, err := config.ResolvePaths(config.MapLookup(f.env), config.Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(paths.QuarantineDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, batch := range entries {
		items, _ := filepath.Glob(filepath.Join(paths.QuarantineDir, batch.Name(), "*", "item"))
		if len(items) != 0 {
			t.Fatalf("deleted cache left quarantined objects: %v", items)
		}
	}

	// Without the opt-in the cycle stays read-only.
	if err := os.MkdirAll(cache, 0700); err != nil {
		t.Fatal(err)
	}
	f.writePolicy(t, "roots:\n  - path: "+root+"\ncollectors:\n  git: false\n  processes: false\n  services: false\n"+
		"caches:\n  - name: build\n    path: "+cache+"\n    action: quarantine\n    retention: none\n"+
		"retention:\n  delete_enabled: true\nprevention:\n  auto_expire: true\n  min_free_percent: 0\n")
	out, stderr, code = f.run(t, "cycle")
	if code != ExitOK || json.Unmarshal([]byte(out), &cycle) != nil || cycle.Quarantine != "disabled" {
		t.Fatalf("cycle without auto_quarantine: %d %s %s", code, stderr, out)
	}
	if _, err := os.Stat(cache); err != nil {
		t.Fatalf("cycle without auto_quarantine moved the cache: %v", err)
	}
}

// A tool can recreate a directory whose earlier copy is still in quarantine.
// The next cycle must leave the new directory alone and still succeed,
// rather than fail on a second receipt for the same source.
func TestScheduledCycleSkipsSourceWithActiveReceipt(t *testing.T) {
	f := newFixture(t)
	root := filepath.Join(f.home, "workspace")
	cache := filepath.Join(root, "tool-cache")
	// Apply always re-observes processes and services; point them at empty
	// fixtures so the host's /proc and units cannot affect the outcome.
	proc := filepath.Join(f.home, "empty-proc")
	units := filepath.Join(f.home, "systemd")
	for _, path := range []string{cache, proc, units} {
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(cache, "payload"), []byte("first"), 0600); err != nil {
		t.Fatal(err)
	}
	f.writePolicy(t, "roots:\n  - path: "+root+"\ncollectors:\n  git: false\n  processes: false\n  services: true\n  proc_root: "+proc+"\n  systemd_dirs:\n    - "+units+"\n  cron_paths: []\n  pm2_dumps: []\n"+
		"caches:\n  - name: tool\n    path: "+cache+"\n    action: quarantine\n    retention: 7d\n"+
		"retention:\n  delete_enabled: true\nprevention:\n  auto_quarantine: true\n  auto_expire: true\n  min_free_percent: 0\n")

	var cycle cycleReport
	out, stderr, code := f.run(t, "cycle")
	if code != ExitOK || json.Unmarshal([]byte(out), &cycle) != nil || cycle.Quarantine != "applied" {
		t.Fatalf("first cycle: %d %s %s", code, stderr, out)
	}
	if _, err := os.Lstat(cache); !os.IsNotExist(err) {
		t.Fatalf("first cycle did not quarantine the cache: %v", err)
	}

	if err := os.MkdirAll(cache, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cache, "payload"), []byte("second"), 0600); err != nil {
		t.Fatal(err)
	}
	out, stderr, code = f.run(t, "cycle")
	if code != ExitOK || json.Unmarshal([]byte(out), &cycle) != nil || cycle.Quarantine != "none" {
		t.Fatalf("cycle with the source's receipt still active: %d %s %s", code, stderr, out)
	}
	if !strings.Contains(cycle.QuarantineReport, cache) || !strings.Contains(cycle.QuarantineReport, "active cleanup receipt") {
		t.Fatalf("active receipt skip was not explained: %+v", cycle)
	}
	if raw, err := os.ReadFile(filepath.Join(cache, "payload")); err != nil || string(raw) != "second" {
		t.Fatalf("recreated source was touched: %q %v", raw, err)
	}
}

// A revalidation whose fresh observation fails (here the process collector
// cannot read its proc root) made no safety decision: the item stays, and
// the cycle fails instead of reporting a refusal. A refusal by a guard
// alone still exits 0 (TestCycleRefusalAloneSucceedsButFailureStillFails).
func TestCycleFailsWhenRevalidationCannotObserve(t *testing.T) {
	f := newFixture(t)
	root := filepath.Join(f.home, "workspace")
	cache := filepath.Join(root, "build-cache")
	units := filepath.Join(f.home, "systemd")
	for _, path := range []string{cache, units} {
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(cache, "payload"), []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	// The scan does not collect processes; apply's revalidation always
	// does, from this proc root, which does not exist.
	missing := filepath.Join(f.home, "no-proc")
	f.writePolicy(t, "roots:\n  - path: "+root+"\ncollectors:\n  git: false\n  processes: false\n  services: true\n  proc_root: "+missing+"\n  systemd_dirs:\n    - "+units+"\n  cron_paths: []\n  pm2_dumps: []\n"+
		"caches:\n  - name: build\n    path: "+cache+"\n    action: quarantine\n    retention: none\n"+
		"retention:\n  delete_enabled: true\nprevention:\n  auto_quarantine: true\n  auto_expire: true\n  min_free_percent: 0\n")
	out, stderr, code := f.run(t, "cycle")
	if code == ExitOK {
		t.Fatalf("a revalidation that could not observe the item passed as a refusal: %s %s", out, stderr)
	}
	if raw, err := os.ReadFile(filepath.Join(cache, "payload")); err != nil || string(raw) != "fixture" {
		t.Fatalf("unobserved item was moved: %q %v", raw, err)
	}
}

// A Git timeout during revalidation leaves only a partial Git report, which
// the evidence check accepts, and a collector_failure protection on the
// fresh entry. That observation is incomplete, not a safety decision: the
// item stays and the cycle fails instead of reporting a refusal.
func TestCycleFailsWhenRevalidationGitTimesOut(t *testing.T) {
	f := newFixture(t)
	root := filepath.Join(f.home, "workspace")
	cache := filepath.Join(root, "build-cache")
	proc := filepath.Join(f.home, "empty-proc")
	units := filepath.Join(f.home, "systemd")
	bin := filepath.Join(f.home, "bin")
	for _, path := range []string{filepath.Join(cache, ".git"), proc, units, bin} {
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(cache, "payload"), []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	// The scan runs no Git collector; apply's revalidation always does,
	// with this git, which outlasts limits.git_timeout.
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte("#!/bin/sh\nexec sleep 30\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	f.writePolicy(t, "roots:\n  - path: "+root+"\ncollectors:\n  git: false\n  processes: false\n  services: true\n  proc_root: "+proc+"\n  systemd_dirs:\n    - "+units+"\n  cron_paths: []\n  pm2_dumps: []\n"+
		"limits:\n  git_timeout: 200ms\n"+
		"caches:\n  - name: build\n    path: "+cache+"\n    action: quarantine\n    retention: none\n"+
		"retention:\n  delete_enabled: true\nprevention:\n  auto_quarantine: true\n  auto_expire: true\n  min_free_percent: 0\n")
	out, stderr, code := f.run(t, "cycle")
	if code == ExitOK {
		t.Fatalf("a revalidation whose Git collector timed out passed as a refusal: %s %s", out, stderr)
	}
	if raw, err := os.ReadFile(filepath.Join(cache, "payload")); err != nil || string(raw) != "fixture" {
		t.Fatalf("unobserved item was moved: %q %v", raw, err)
	}
}
