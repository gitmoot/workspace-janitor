//go:build linux

package cli

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/gitmoot/workspace-janitor/internal/config"
	"github.com/gitmoot/workspace-janitor/internal/store"
	"github.com/gitmoot/workspace-janitor/internal/workspacearchive"
	"golang.org/x/sys/unix"
)

// scratchFixture is an isolated home with one inventory root, a scratch
// directory outside it, a protected archive directory and a fixture procfs.
type scratchFixture struct {
	*fixture
	work, scratch, archive, proc string
	// idle replaces the default 24h idle. extra is appended at the top
	// level, limits under limits: and options under the scratch_cleanup
	// entry. protect, patterns and regenerable extend protect.paths,
	// protect.name_patterns and the regenerable list.
	idle, extra, limits, options   string
	protect, patterns, regenerable []string
}

func newScratchFixture(t *testing.T) *scratchFixture {
	t.Helper()
	f := newFixture(t)
	home, err := filepath.EvalSymlinks(f.home)
	if err != nil {
		t.Fatal(err)
	}
	f.home, f.env[config.EnvHome] = home, home
	x := &scratchFixture{fixture: f, work: filepath.Join(home, "work"), scratch: filepath.Join(home, "scratch"),
		archive: filepath.Join(home, "archive"), proc: filepath.Join(home, "proc"), regenerable: []string{"go-build*", "bunx-*"}}
	for _, dir := range []string{x.work, x.scratch, x.archive, x.proc} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	x.write(t)
	// Every fixture entry is created now, so idle ages are measured on a
	// clock two days ahead.
	x.shift(t, 48*time.Hour)
	return x
}

func (x *scratchFixture) shift(t *testing.T, by time.Duration) {
	t.Helper()
	previous := scratchNow
	scratchNow = func() time.Time { return time.Now().UTC().Add(by) }
	t.Cleanup(func() { scratchNow = previous })
}

func (x *scratchFixture) write(t *testing.T) {
	t.Helper()
	idle := x.idle
	if idle == "" {
		idle = "24h"
	}
	x.writePolicy(t, fmt.Sprintf(`roots:
  - path: %s
    max_depth: 1
protect:
  paths: [%s]
  name_patterns: [%s]
collectors:
  proc_root: %s
  systemd_dirs: []
  cron_paths: []
  pm2_dumps: []
prevention:
  min_free_bytes: 0
  min_free_percent: 0
limits:
  command_timeout: 30s
%sscratch_cleanup:
  - path: %s
    idle: %s
    every: 48h
    skip: ["keep-me-*", "tmux-*"]
    regenerable: [%s]
    archive:
      directory: %s
%s%s`, x.work, strings.Join(append([]string{x.archive}, x.protect...), ", "), quoted(append([]string{"*token*", "notes.private", "[^a-z]*.DAT"}, x.patterns...)),
		x.proc, x.limits, x.scratch, idle, quoted(x.regenerable), x.archive, x.options, x.extra))
}

func quoted(values []string) string {
	out := make([]string, len(values))
	for i, value := range values {
		out[i] = fmt.Sprintf("%q", value)
	}
	return strings.Join(out, ", ")
}

func (x *scratchFixture) entry(t *testing.T, name string, files map[string]string) string {
	t.Helper()
	path := filepath.Join(x.scratch, name)
	if files == nil {
		if err := os.WriteFile(path, []byte(name+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}
	for file, data := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(path, file)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(path, file), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

func (x *scratchFixture) cleanup(t *testing.T, act bool) (scratchRunReport, string, ExitCode) {
	t.Helper()
	args := []string{"--format", "json", "scratch"}
	if act {
		args = append(args, "--dry-run=false", "--confirm")
	}
	out, stderr, code := x.run(t, args...)
	var doc struct {
		Data scratchReport `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil || len(doc.Data.Runs) != 1 {
		t.Fatalf("%v: exit=%d %v\nstdout=%s\nstderr=%s", args, code, err, out, stderr)
	}
	return doc.Data.Runs[0], stderr, code
}

func (x *scratchFixture) mustCleanup(t *testing.T, act bool) scratchRunReport {
	t.Helper()
	report, stderr, code := x.cleanup(t, act)
	if code != ExitOK {
		t.Fatalf("scratch: exit=%d %s %+v", code, stderr, report)
	}
	return report
}

func scratchStatus(t *testing.T, report scratchRunReport, entry string) scratchItem {
	t.Helper()
	for _, item := range report.Items {
		if item.Entry == entry {
			return item
		}
	}
	t.Fatalf("%s missing from the scratch report: %+v", entry, report.Items)
	return scratchItem{}
}

func exists(t *testing.T, path string) bool {
	t.Helper()
	_, err := os.Lstat(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return err == nil
}

func (x *scratchFixture) deletions(t *testing.T, runID string) []store.ScratchDeletion {
	t.Helper()
	db, err := store.OpenExisting(context.Background(), x.paths(t).DatabaseFile)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var out []store.ScratchDeletion
	if err := db.Read(context.Background(), func(tx *store.Tx) error {
		var err error
		out, err = tx.ScratchDeletions(context.Background(), runID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func (x *scratchFixture) paths(t *testing.T) config.Paths {
	t.Helper()
	paths, err := config.ResolvePaths(config.MapLookup(x.env), config.Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	return paths
}

// Thousands of idle entries are archived by one run: the run receipt pins
// the archive manifest, which names every entry, instead of listing them
// itself. Formerly a 64 KiB receipt deferred all but about 1,500 of these
// 40-byte names, so a /tmp backlog of tens of thousands took weeks. An
// entry of such a run still restores by name. (Each deletion receipt is its
// own synced commit, so the count stays modest to keep the suite fast.)
func TestScratchArchivesThousandsOfEntriesInOneRun(t *testing.T) {
	x := newScratchFixture(t)
	const count = 2000
	for i := range count {
		x.entry(t, fmt.Sprintf("%05d-%s", i, strings.Repeat("n", 34)), nil)
	}
	report := x.mustCleanup(t, true)
	if report.Status != "completed" || report.Archived != count || report.Deferred != 0 {
		t.Fatalf("one run must archive all %d entries: archived=%d deferred=%d status=%s", count, report.Archived, report.Deferred, report.Status)
	}
	if names, err := os.ReadDir(x.scratch); err != nil || len(names) != 0 {
		t.Fatalf("%d entries left after the run (%v)", len(names), err)
	}
	if receipts := x.deletions(t, report.RunID); len(receipts) != count {
		t.Fatalf("%d deletion receipts, want %d", len(receipts), count)
	}
	entry := fmt.Sprintf("%05d-%s", 1234, strings.Repeat("n", 34))
	for _, args := range [][]string{nil, {"--dry-run=false", "--confirm"}} {
		if out, stderr, code := x.run(t, append([]string{"scratch", "restore", report.RunID, entry}, args...)...); code != ExitOK {
			t.Fatalf("restore %v: exit=%d %s %s", args, code, out, stderr)
		}
	}
	if data, err := os.ReadFile(filepath.Join(x.scratch, entry)); err != nil || string(data) != entry+"\n" {
		t.Fatalf("restored %s = %q %v", entry, data, err)
	}
	if out, stderr, code := x.run(t, "scratch", "restore", report.RunID, "never-archived"); code == ExitOK || !strings.Contains(stderr, "archived no entry") {
		t.Fatalf("verify of an entry the run never archived: exit=%d %s %s", code, out, stderr)
	}
}

// max_archive_entries_per_run bounds the entries one run archives; the rest
// is deferred before any archive exists and taken by the next run.
// Regenerable entries are not archived and not counted. A preview defers
// exactly what the acting run defers.
func TestScratchDefersArchivedEntriesBeyondTheEntryCap(t *testing.T) {
	x := newScratchFixture(t)
	x.options = "    max_archive_entries_per_run: 3\n"
	x.write(t)
	for i := range 5 {
		x.entry(t, fmt.Sprintf("entry-%d", i), map[string]string{"a": fmt.Sprintf("%d\n", i)})
	}
	regen := x.entry(t, "go-build1", map[string]string{"o": "obj\n"})
	preview := x.mustCleanup(t, false)
	first := x.mustCleanup(t, true)
	if first.Archived != 3 || first.Deferred != 2 || first.Deleted != 1 || exists(t, regen) {
		t.Fatalf("first run: archived=%d deferred=%d regenerable=%d, want 3/2/1", first.Archived, first.Deferred, first.Deleted)
	}
	if preview.WouldArchive != first.Archived || preview.Deferred != first.Deferred {
		t.Fatalf("preview would archive %d and defer %d; the acting run archived %d and deferred %d",
			preview.WouldArchive, preview.Deferred, first.Archived, first.Deferred)
	}
	for _, item := range first.Items {
		if item.Status == scratchDeferred && !strings.Contains(item.Reason, "max_archive_entries_per_run 3") {
			t.Fatalf("deferred reason = %q", item.Reason)
		}
	}
	if second := x.mustCleanup(t, true); second.Archived != 2 || second.Deferred != 0 {
		t.Fatalf("second run: archived=%d deferred=%d, want 2/0", second.Archived, second.Deferred)
	}
}

// When max_bytes_per_run defers entries, the largest go first, so a big
// entry is not starved behind many small, longer-idle ones; the leftover
// budget still takes small entries.
func TestScratchBoundedRunTakesTheLargestEntriesFirst(t *testing.T) {
	x := newScratchFixture(t)
	x.options = "    max_bytes_per_run: 1000\n"
	x.write(t)
	older := time.Now().Add(-10 * time.Hour)
	for i := range 10 {
		small := x.entry(t, fmt.Sprintf("small-%d", i), map[string]string{"a": strings.Repeat("s", 100)})
		for _, path := range []string{filepath.Join(small, "a"), small} {
			if err := os.Chtimes(path, older, older); err != nil {
				t.Fatal(err)
			}
		}
	}
	big := x.entry(t, "big", map[string]string{"a": strings.Repeat("b", 900)})
	report := x.mustCleanup(t, true)
	if exists(t, big) || report.Archived != 2 || report.Deferred != 9 || report.FreedBytes != 1000 {
		t.Fatalf("big kept=%v archived=%d deferred=%d freed=%d, want the 900-byte entry and one small one", exists(t, big), report.Archived, report.Deferred, report.FreedBytes)
	}
	if item := scratchStatus(t, report, "small-0"); item.Status != scratchArchived {
		t.Fatalf("leftover budget goes to the longest idle, then by name: small-0 = %+v", item)
	}
}

// Skip globs are never touched, regenerable globs are deleted without an
// archive, everything else idle is archived and verified before deletion,
// and the preview changes nothing.
func TestScratchHonorsSkipAndRegenerableFromPolicy(t *testing.T) {
	x := newScratchFixture(t)
	skipped := x.entry(t, "keep-me-1", map[string]string{"a": "keep\n"})
	regen := x.entry(t, "go-build123", map[string]string{"b/c.a": "object\n"})
	plain := x.entry(t, "plain", map[string]string{"report.txt": "payload\n", "nested/data.bin": "data\n"})
	file := x.entry(t, "loose.log", nil)

	preview := x.mustCleanup(t, false)
	for name, want := range map[string]string{"keep-me-1": scratchSkipped, "go-build123": scratchWouldDelete, "plain": scratchWouldArchive, "loose.log": scratchWouldArchive} {
		if got := scratchStatus(t, preview, name); got.Status != want {
			t.Errorf("preview %s = %+v, want %s", name, got, want)
		}
	}
	for _, path := range []string{skipped, regen, plain, file} {
		if !exists(t, path) {
			t.Fatalf("preview removed %s", path)
		}
	}
	if preview.WouldArchive != 2 || preview.WouldDelete != 1 || preview.WouldFreeBytes <= 0 || preview.Archived != 0 || preview.Deleted != 0 || preview.FreedBytes != 0 {
		t.Fatalf("preview summary = %+v, want 2 would_archive, 1 would_delete and nothing done", preview)
	}
	for _, name := range []string{"go-build123", "plain", "loose.log"} {
		if reason := scratchStatus(t, preview, name).Reason; !strings.HasPrefix(reason, "would be") {
			t.Errorf("preview reason for %s reads as done: %q", name, reason)
		}
	}
	if entries, _ := os.ReadDir(x.archive); len(entries) != 0 {
		t.Fatalf("preview wrote %d archive files", len(entries))
	}

	report := x.mustCleanup(t, true)
	if report.Status != "completed" || report.Archive == nil || report.Archived != 2 || report.Deleted != 1 {
		t.Fatalf("run = %+v", report)
	}
	if !exists(t, skipped) || exists(t, regen) || exists(t, plain) || exists(t, file) {
		t.Fatalf("after the run: skip kept=%v regenerable kept=%v plain kept=%v file kept=%v", exists(t, skipped), exists(t, regen), exists(t, plain), exists(t, file))
	}
	archived := append([]string(nil), report.Archive.Entries...)
	sort.Strings(archived)
	if strings.Join(archived, ",") != "loose.log,plain" {
		t.Fatalf("archive entries = %v, want only the non-regenerable entries", report.Archive.Entries)
	}
	dispositions := map[string]string{}
	for _, deletion := range x.deletions(t, report.RunID) {
		dispositions[deletion.Entry] = deletion.Disposition
	}
	if dispositions["go-build123"] != store.ScratchRegenerable || dispositions["plain"] != store.ScratchArchived || dispositions["loose.log"] != store.ScratchArchived || len(dispositions) != 3 {
		t.Fatalf("deletion receipts = %v", dispositions)
	}
}

// A sensitive name anywhere inside an entry (file or directory, built-in or
// from protect.name_patterns, in any letter case) keeps the whole entry
// local: neither archived nor deleted, even when it is regenerable. So do
// fifos, at the top or inside.
func TestScratchSensitiveNamesAndFifosKeepEntriesLocal(t *testing.T) {
	x := newScratchFixture(t)
	builtin := x.entry(t, "deploy", map[string]string{"deep/certs/server.pem": "-----BEGIN-----\n"})
	policyDir := x.entry(t, "stash", map[string]string{"MyTOKEN-cache/value": "abc\n"})
	policyFile := x.entry(t, "bunx-123", map[string]string{"sub/notes.private": "x\n"})
	fifoInside := x.entry(t, "pipes", map[string]string{"readme": "x\n"})
	if err := unix.Mkfifo(filepath.Join(fifoInside, "ctl"), 0o600); err != nil {
		t.Fatal(err)
	}
	fifoTop := filepath.Join(x.scratch, "fifo")
	if err := unix.Mkfifo(fifoTop, 0o600); err != nil {
		t.Fatal(err)
	}
	plain := x.entry(t, "plain", map[string]string{"a": "a\n"})

	report := x.mustCleanup(t, true)
	for path, reason := range map[string]string{builtin: "sensitive", policyDir: "sensitive", policyFile: "sensitive", fifoInside: "unsupported", fifoTop: ""} {
		item := scratchStatus(t, report, filepath.Base(path))
		if item.Status != scratchKept || !strings.Contains(item.Reason, reason) || !exists(t, path) {
			t.Errorf("%s = %+v (exists=%v), want kept for %q", path, item, exists(t, path), reason)
		}
	}
	if exists(t, plain) || report.Archive == nil || strings.Join(report.Archive.Entries, ",") != "plain" {
		t.Fatalf("only plain should be archived and removed: %+v", report.Archive)
	}
}

// An entry a process uses (here as its working directory) is kept; one
// changed within idle is kept.
func TestScratchKeepsInUseAndRecentlyChangedEntries(t *testing.T) {
	x := newScratchFixture(t)
	live := x.entry(t, "live", map[string]string{"a": "a\n"})
	pid := filepath.Join(x.proc, "424242")
	if err := os.MkdirAll(pid, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(live, "a"), filepath.Join(pid, "cwd")); err != nil {
		t.Fatal(err)
	}
	report := x.mustCleanup(t, true)
	if item := scratchStatus(t, report, "live"); item.Status != scratchKept || !strings.Contains(item.Reason, "in use") || !exists(t, live) {
		t.Fatalf("in-use entry = %+v", item)
	}

	// On the real clock every fixture entry changed moments ago.
	x.shift(t, 0)
	recent := x.entry(t, "recent", map[string]string{"a": "a\n"})
	report = x.mustCleanup(t, true)
	if item := scratchStatus(t, report, "recent"); item.Status != scratchKept || !strings.Contains(item.Reason, "changed") || !exists(t, recent) {
		t.Fatalf("recently changed entry = %+v", item)
	}
}

// gitmoot/workspace-janitor#197: systemd-tmpfiles-clean restores the times
// of what it scans every day, which bumps their ctime, so an idle measured
// from ctime is never reached under /tmp. Idle is measured from the newest
// mtime in the entry; a member modified within idle, or in the future,
// still keeps the whole entry.
func TestScratchIdleIsMeasuredFromMtimeNotCtime(t *testing.T) {
	x := newScratchFixture(t)
	x.idle = "72h"
	x.write(t)
	// Chtimes cannot set a ctime: like systemd-tmpfiles-clean restoring the
	// times of what it scanned, backdate moves every ctime to now. On a
	// clock one hour ahead, those ctimes are 1h old and every age below is
	// one hour older than written.
	x.shift(t, time.Hour)
	stale := x.entry(t, "stale", map[string]string{"a": "a\n", "sub/b": "b\n"})
	backdate(t, stale, 95*time.Hour)
	recentMember := x.entry(t, "recent-member", map[string]string{"a": "a\n", "sub/b": "b\n"})
	backdate(t, recentMember, 95*time.Hour)
	if err := os.Chtimes(filepath.Join(recentMember, "sub", "b"), time.Now(), time.Now()); err != nil {
		t.Fatal(err)
	}
	future := x.entry(t, "future", map[string]string{"a": "a\n"})
	backdate(t, future, 95*time.Hour)
	if err := os.Chtimes(filepath.Join(future, "a"), time.Now(), time.Now().Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}

	preview := x.mustCleanup(t, false)
	item := scratchStatus(t, preview, "stale")
	if item.Status != scratchWouldArchive {
		t.Fatalf("entry with mtime 4 days old and ctime 1h old under idle 72h = %+v", item)
	}
	if idle, err := time.ParseDuration(item.IdleFor); err != nil || idle < 95*time.Hour {
		t.Fatalf("stale idle_for = %q, want about 96h from its mtime", item.IdleFor)
	}
	if item := scratchStatus(t, preview, "recent-member"); item.Status != scratchKept || !strings.Contains(item.Reason, "changed") {
		t.Fatalf("entry with a member modified 1h ago = %+v", item)
	}
	if item := scratchStatus(t, preview, "future"); item.Status != scratchKept || !strings.Contains(item.Reason, "future") {
		t.Fatalf("entry with a future mtime = %+v", item)
	}

	report := x.mustCleanup(t, true)
	if item := scratchStatus(t, report, "stale"); item.Status != scratchArchived || exists(t, stale) {
		t.Fatalf("stale entry after the run = %+v", item)
	}
	if !exists(t, recentMember) || !exists(t, future) {
		t.Fatal("an entry modified within idle, or in the future, was removed")
	}
}

// The same holds for regenerable_idle: a regenerable entry whose mtime is
// past it is deleted although its ctime was bumped within it.
func TestScratchRegenerableIdleIsMeasuredFromMtimeNotCtime(t *testing.T) {
	x := newScratchFixture(t)
	x.idle = "72h"
	x.options = "    regenerable_idle: 2h\n"
	x.write(t)
	// On a clock one hour ahead, every ctime is 1h old, and so is young's
	// mtime; go-build-old's mtime is 3h old.
	x.shift(t, time.Hour)
	regen := x.entry(t, "go-build-old", map[string]string{"b/c.a": "object\n"})
	backdate(t, regen, 2*time.Hour)
	young := x.entry(t, "go-build-young", map[string]string{"b/c.a": "object\n"})

	preview := x.mustCleanup(t, false)
	if item := scratchStatus(t, preview, "go-build-old"); item.Status != scratchWouldDelete {
		t.Fatalf("regenerable entry with mtime 3h old and ctime 1h old under regenerable_idle 2h = %+v", item)
	}
	if item := scratchStatus(t, preview, "go-build-young"); item.Status != scratchKept || !strings.Contains(item.Reason, "changed") {
		t.Fatalf("regenerable entry modified 1h ago = %+v", item)
	}
	report := x.mustCleanup(t, true)
	if item := scratchStatus(t, report, "go-build-old"); item.Status != scratchDeleted || exists(t, regen) {
		t.Fatalf("regenerable entry after the run = %+v", item)
	}
	if !exists(t, young) {
		t.Fatal("a regenerable entry modified within regenerable_idle was removed")
	}
}

// An mtime past 2262 does not fit in int64 nanoseconds. Wrapped, 2300-01-01
// read as 1715 and a regenerable entry looked centuries idle; it must be
// kept as unobservable instead.
func TestScratchKeepsAnEntryWithAnUnrepresentableMtime(t *testing.T) {
	x := newScratchFixture(t)
	far := x.entry(t, "go-build-2300", map[string]string{"b/c.a": "object\n"})
	// os.Chtimes goes through UnixNano, which cannot hold 2300 either.
	when := time.Date(2300, 1, 1, 0, 0, 0, 0, time.UTC).Unix()
	member := filepath.Join(far, "b", "c.a")
	if err := unix.UtimesNanoAt(unix.AT_FDCWD, member, []unix.Timespec{{Sec: when}, {Sec: when}}, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		t.Skipf("the test filesystem refuses an mtime of 2300-01-01: %v", err)
	}
	var sx unix.Statx_t
	if err := unix.Statx(unix.AT_FDCWD, member, unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MTIME, &sx); err != nil {
		t.Fatal(err)
	}
	if sx.Mtime.Sec != when {
		t.Skipf("the test filesystem stored the 2300-01-01 mtime as %d", sx.Mtime.Sec)
	}

	report := x.mustCleanup(t, true)
	if item := scratchStatus(t, report, "go-build-2300"); item.Status != scratchKept || !strings.Contains(item.Reason, "could not be observed") || !exists(t, far) {
		t.Fatalf("entry with an mtime of 2300-01-01 = %+v", item)
	}
}

// The deletion-time in-use recheck reads processes from the freshly loaded
// policy's proc_root, like every other deletion-time check.
func TestScratchInUseRecheckUsesFreshProcRoot(t *testing.T) {
	x := newScratchFixture(t)
	live := x.entry(t, "plain", map[string]string{"a": "a\n"})
	proc := filepath.Join(x.home, "proc-late")
	pid := filepath.Join(proc, "424242")
	if err := os.MkdirAll(pid, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(live, "a"), filepath.Join(pid, "cwd")); err != nil {
		t.Fatal(err)
	}
	previous := scratchBeforeDeletion
	t.Cleanup(func() { scratchBeforeDeletion = previous })
	scratchBeforeDeletion = func() {
		x.proc = proc
		x.write(t)
	}
	report := x.mustCleanup(t, true)
	if item := scratchStatus(t, report, "plain"); item.Status != scratchKept || !strings.Contains(item.Reason, "in use at deletion time") || !exists(t, live) {
		t.Fatalf("entry in use under the fresh proc_root = %+v", item)
	}
}

// A published archive that fails the read-back before deletion deletes
// nothing at all, regenerable entries included, and records no deletion.
func TestScratchArchiveMismatchDeletesNothing(t *testing.T) {
	x := newScratchFixture(t)
	plain := x.entry(t, "plain", map[string]string{"a": strings.Repeat("payload\n", 64)})
	regen := x.entry(t, "go-build9", map[string]string{"o": "obj\n"})
	previous := createScratchArchive
	t.Cleanup(func() { createScratchArchive = previous })
	createScratchArchive = func(dir *workspacearchive.ScratchDir, ctx context.Context, dest config.WorkspaceArchiveCategoryDestination, runID string, entries []workspacearchive.ScratchEntry, preflight func() error) (workspacearchive.ScratchManifest, *workspacearchive.Binding, error) {
		m, binding, err := previous(dir, ctx, dest, runID, entries, preflight)
		if err == nil {
			tarPath := filepath.Join(dest.Directory, m.TarFile)
			data, readErr := os.ReadFile(tarPath)
			if readErr != nil {
				t.Fatal(readErr)
			}
			// Damage file content past the first tar header.
			data[1024] ^= 0xff
			if writeErr := os.WriteFile(tarPath, data, 0o600); writeErr != nil {
				t.Fatal(writeErr)
			}
		}
		return m, binding, err
	}
	report, stderr, code := x.cleanup(t, true)
	if code == ExitOK || report.Status != "failed" || !strings.Contains(stderr, "verification") {
		t.Fatalf("damaged archive: exit=%d %s %+v", code, stderr, report)
	}
	if !exists(t, plain) || !exists(t, regen) {
		t.Fatalf("a damaged archive deleted entries: plain=%v regenerable=%v", exists(t, plain), exists(t, regen))
	}
	if report.Archived != 0 || report.Deleted != 0 {
		t.Fatalf("report claims deletions: %+v", report)
	}
}

// An entry that changes after it was archived is kept, and the change is
// not lost; untouched entries of the same run are still removed.
func TestScratchEntryChangedAfterArchiveIsKept(t *testing.T) {
	x := newScratchFixture(t)
	changed := x.entry(t, "changed", map[string]string{"a": "before\n"})
	other := x.entry(t, "other", map[string]string{"b": "b\n"})
	previous := createScratchArchive
	t.Cleanup(func() { createScratchArchive = previous })
	createScratchArchive = func(dir *workspacearchive.ScratchDir, ctx context.Context, dest config.WorkspaceArchiveCategoryDestination, runID string, entries []workspacearchive.ScratchEntry, preflight func() error) (workspacearchive.ScratchManifest, *workspacearchive.Binding, error) {
		m, binding, err := previous(dir, ctx, dest, runID, entries, preflight)
		if writeErr := os.WriteFile(filepath.Join(changed, "a"), []byte("after the archive\n"), 0o644); writeErr != nil {
			t.Fatal(writeErr)
		}
		return m, binding, err
	}
	report := x.mustCleanup(t, true)
	if item := scratchStatus(t, report, "changed"); item.Status != scratchKept || !strings.Contains(item.Reason, "changed") {
		t.Fatalf("changed entry = %+v", item)
	}
	if data, err := os.ReadFile(filepath.Join(changed, "a")); err != nil || string(data) != "after the archive\n" {
		t.Fatalf("changed entry lost its change: %q %v", data, err)
	}
	if exists(t, other) {
		t.Fatal("the unchanged entry of the same run was not removed")
	}
}

// The cycle runs a scratch directory only when it is due: never run, or its
// last run started at least `every` ago.
func TestScratchCycleHonorsEvery(t *testing.T) {
	x := newScratchFixture(t)
	first := x.entry(t, "first", map[string]string{"a": "a\n"})
	cycle := func() []scratchRunReport {
		t.Helper()
		out, stderr, code := x.run(t, "cycle")
		if code != ExitOK {
			t.Fatalf("cycle: exit=%d %s %s", code, stderr, out)
		}
		var report struct {
			ScratchCleanup []scratchRunReport `json:"scratch_cleanup"`
		}
		if err := json.Unmarshal([]byte(out), &report); err != nil || len(report.ScratchCleanup) != 1 {
			t.Fatalf("cycle output: %v\n%s", err, out)
		}
		return report.ScratchCleanup
	}
	if runs := cycle(); runs[0].Status != "completed" || exists(t, first) {
		t.Fatalf("first cycle = %+v (first exists=%v)", runs[0], exists(t, first))
	}
	second := x.entry(t, "second", map[string]string{"a": "a\n"})
	if runs := cycle(); runs[0].Status != "not_due" || runs[0].NextDue == nil || !exists(t, second) {
		t.Fatalf("cycle within every = %+v (second exists=%v)", runs[0], exists(t, second))
	}
	x.shift(t, 48*time.Hour+49*time.Hour)
	if runs := cycle(); runs[0].Status != "completed" || exists(t, second) {
		t.Fatalf("cycle after every = %+v (second exists=%v)", runs[0], exists(t, second))
	}
}

// Without scratch_cleanup nothing changes: the command refuses, the cycle
// reports no scratch step and the directory is untouched.
func TestScratchDefaultPolicyDoesNothing(t *testing.T) {
	x := newScratchFixture(t)
	x.writePolicy(t, fmt.Sprintf("roots:\n  - path: %s\n    max_depth: 1\ncollectors:\n  proc_root: %s\n  systemd_dirs: []\n  cron_paths: []\n  pm2_dumps: []\nprevention:\n  min_free_bytes: 0\n  min_free_percent: 0\n", x.work, x.proc))
	old := x.entry(t, "old", map[string]string{"a": "a\n"})
	if out, stderr, code := x.run(t, "scratch", "--dry-run=false", "--confirm"); code == ExitOK || !strings.Contains(stderr, "no scratch_cleanup") {
		t.Fatalf("scratch without policy: exit=%d %s %s", code, out, stderr)
	}
	out, stderr, code := x.run(t, "cycle")
	if code != ExitOK || strings.Contains(out, "scratch_cleanup") {
		t.Fatalf("cycle without scratch policy: exit=%d %s %s", code, out, stderr)
	}
	if !exists(t, old) {
		t.Fatal("default policy removed a scratch entry")
	}
}

// An archived entry restores byte for byte (directory with a symlink, and a
// single file) to its original path or elsewhere, never over an existing
// path.
func TestScratchRestoreRoundTrip(t *testing.T) {
	x := newScratchFixture(t)
	dir := x.entry(t, "project", map[string]string{"notes.txt": "hello\n", "deep/data.bin": strings.Repeat("z", 5000)})
	if err := os.Symlink("deep/data.bin", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	file := x.entry(t, "single.log", nil)
	report := x.mustCleanup(t, true)
	if exists(t, dir) || exists(t, file) || report.Archive == nil {
		t.Fatalf("entries not archived and removed: %+v", report)
	}
	restore := func(args ...string) (string, ExitCode) {
		out, stderr, code := x.run(t, append([]string{"--format", "json", "scratch", "restore", report.RunID}, args...)...)
		return out + stderr, code
	}
	if out, code := restore("project"); code != ExitOK || exists(t, dir) || !strings.Contains(out, `"verified"`) {
		t.Fatalf("restore preview: exit=%d %s", code, out)
	}
	if out, code := restore("project", "--dry-run=false", "--confirm"); code != ExitOK {
		t.Fatalf("restore: exit=%d %s", code, out)
	}
	for name, want := range map[string]string{"notes.txt": "hello\n", "deep/data.bin": strings.Repeat("z", 5000)} {
		if data, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(data) != want {
			t.Fatalf("restored %s = %d bytes, %v", name, len(data), err)
		}
	}
	if target, err := os.Readlink(filepath.Join(dir, "link")); err != nil || target != "deep/data.bin" {
		t.Fatalf("restored symlink = %q %v", target, err)
	}
	if out, code := restore("project", "--dry-run=false", "--confirm"); code == ExitOK || !strings.Contains(out, "must not exist") {
		t.Fatalf("restore over an existing path: exit=%d %s", code, out)
	}
	elsewhere := filepath.Join(x.home, "restored.log")
	if out, code := restore("single.log", "--restore-to", elsewhere, "--dry-run=false", "--confirm"); code != ExitOK {
		t.Fatalf("file restore: exit=%d %s", code, out)
	}
	if data, err := os.ReadFile(elsewhere); err != nil || string(data) != "single.log\n" {
		t.Fatalf("restored file = %q %v", data, err)
	}
	if out, code := restore("never-archived", "--dry-run=false", "--confirm"); code == ExitOK {
		t.Fatalf("restore of an unarchived entry: %s", out)
	}
}

// A scratch directory has its own listing bound: one larger than
// limits.max_dir_entries (which bounds inventory scans) is still cleaned,
// and one larger than scratch max_entries is refused as a whole, with
// nothing deleted, instead of cleaning a partial listing.
func TestScratchMaxEntriesBoundsTheListing(t *testing.T) {
	x := newScratchFixture(t)
	x.limits, x.options = "  max_dir_entries: 3\n", "    max_entries: 10\n"
	x.write(t)
	var paths []string
	for i := range 6 {
		paths = append(paths, x.entry(t, fmt.Sprintf("entry-%d", i), map[string]string{"a": fmt.Sprintf("%d\n", i)}))
	}
	report := x.mustCleanup(t, true)
	if report.Archived != 6 || report.Archive == nil || len(report.Archive.Entries) != 6 {
		t.Fatalf("6 entries above limits.max_dir_entries 3 but within max_entries 10: %+v", report)
	}
	for _, path := range paths {
		if exists(t, path) {
			t.Fatalf("%s was not cleaned", path)
		}
	}

	for i := range 6 {
		paths[i] = x.entry(t, fmt.Sprintf("again-%d", i), map[string]string{"a": "again\n"})
	}
	x.options = "    max_entries: 4\n"
	x.write(t)
	refused, stderr, code := x.cleanup(t, true)
	if code == ExitOK || refused.Status != "failed" || !strings.Contains(refused.Error, "4-entry bound") || !strings.Contains(stderr, "nothing is touched") {
		t.Fatalf("6 entries above max_entries 4: exit=%d %s %+v", code, stderr, refused)
	}
	for _, path := range paths {
		if !exists(t, path) {
			t.Fatalf("a refused listing deleted %s", path)
		}
	}
	if refused.Archived != 0 || refused.Deleted != 0 || refused.Archive != nil {
		t.Fatalf("a refused listing reports work: %+v", refused)
	}
}

// A case-significant class in protect.name_patterns keeps protecting:
// "[^a-z]*.DAT" (in the fixture) matches "Ledger.DAT" as written even
// though the folded pattern never matches the folded name, and still does not
// match "ledger.dat".
func TestScratchCaseSignificantNamePatternsStillProtect(t *testing.T) {
	x := newScratchFixture(t)
	upper := x.entry(t, "books", map[string]string{"q3/Ledger.DAT": "1,2,3\n"})
	lower := x.entry(t, "notes", map[string]string{"q3/ledger.dat": "1,2,3\n"})
	report := x.mustCleanup(t, true)
	if item := scratchStatus(t, report, "books"); item.Status != scratchKept || !strings.Contains(item.Reason, "Ledger.DAT") || !exists(t, upper) {
		t.Fatalf("entry holding Ledger.DAT = %+v (exists=%v), want kept local", item, exists(t, upper))
	}
	if exists(t, lower) {
		t.Fatal("ledger.dat matched the case-significant class pattern")
	}
}

// The policy decides again, freshly loaded, right before deletion, for every
// run shape: a KEEP, a protect.paths entry, a narrowed regenerable list or a
// new name pattern written while the run is in flight keeps the affected
// entries; untouched entries are still removed.
func TestScratchPolicyChangeBeforeDeletionKeepsEntries(t *testing.T) {
	t.Run("regenerable only", func(t *testing.T) {
		x := newScratchFixture(t)
		paths := map[string]string{}
		for _, name := range []string{"go-build1", "go-build2", "go-build3", "go-build4"} {
			paths[name] = x.entry(t, name, map[string]string{"o": name + "\n"})
		}
		previous := scratchBeforeDeletion
		t.Cleanup(func() { scratchBeforeDeletion = previous })
		scratchBeforeDeletion = func() {
			x.extra = fmt.Sprintf("workspace_archive_keep:\n  - path: %s\n    owner: seat-b\n    reference: keep-msg-9\n", paths["go-build1"])
			x.protect = []string{paths["go-build2"]}
			x.regenerable = []string{"go-build1", "go-build2", "go-build4", "bunx-*"}
			x.write(t)
		}
		report := x.mustCleanup(t, true)
		if report.Archive != nil {
			t.Fatalf("a regenerable-only run archived: %+v", report.Archive)
		}
		for name, fragment := range map[string]string{"go-build1": "workspace_archive_keep", "go-build2": "protect.paths", "go-build3": "regenerable"} {
			item := scratchStatus(t, report, name)
			if item.Status != scratchKept || !strings.Contains(item.Reason, fragment) || !exists(t, paths[name]) {
				t.Errorf("%s = %+v (exists=%v), want kept for %q", name, item, exists(t, paths[name]), fragment)
			}
		}
		if exists(t, paths["go-build4"]) || report.Deleted != 1 {
			t.Fatalf("the unaffected regenerable entry was not deleted: %+v", report)
		}
	})
	t.Run("archive run", func(t *testing.T) {
		x := newScratchFixture(t)
		kept := x.entry(t, "plain-keep", map[string]string{"a": "a\n"})
		secret := x.entry(t, "plain-secret", map[string]string{"deep/x.late": "b\n"})
		ok := x.entry(t, "plain-ok", map[string]string{"c": "c\n"})
		previous := scratchBeforeDeletion
		t.Cleanup(func() { scratchBeforeDeletion = previous })
		scratchBeforeDeletion = func() {
			x.extra = fmt.Sprintf("workspace_archive_keep:\n  - path: %s\n    owner: seat-b\n    reference: keep-msg-9\n", kept)
			x.patterns = []string{"*.late"}
			x.write(t)
		}
		report := x.mustCleanup(t, true)
		if report.Archive == nil || len(report.Archive.Entries) != 3 {
			t.Fatalf("archive = %+v, want all three entries archived before the change", report.Archive)
		}
		for path, fragment := range map[string]string{kept: "workspace_archive_keep", secret: "x.late"} {
			item := scratchStatus(t, report, filepath.Base(path))
			if item.Status != scratchKept || !strings.Contains(item.Reason, fragment) || !exists(t, path) {
				t.Errorf("%s = %+v (exists=%v), want kept for %q", path, item, exists(t, path), fragment)
			}
		}
		if exists(t, ok) || report.Archived != 1 {
			t.Fatalf("the unaffected archived entry was not deleted: %+v", report)
		}
	})
}

// The report lists at most scratchListedMax items of any status, selected
// entries included, and counts every entry, listed or not.
func TestScratchReportListsAtMostTheBound(t *testing.T) {
	x := newScratchFixture(t)
	previous := scratchListedMax
	t.Cleanup(func() { scratchListedMax = previous })
	scratchListedMax = 3
	x.entry(t, "keep-me-0", map[string]string{"a": "skip\n"})
	for i := range 5 {
		x.entry(t, fmt.Sprintf("entry-%d", i), map[string]string{"a": "xy\n"})
	}
	preview := x.mustCleanup(t, false)
	if len(preview.Items) != 3 || preview.Unlisted != 3 || preview.WouldArchive != 5 || preview.Skipped != 1 || preview.WouldFreeBytes != 15 {
		t.Fatalf("preview: %d items, unlisted %d, would_archive %d, skipped %d, would free %d", len(preview.Items), preview.Unlisted, preview.WouldArchive, preview.Skipped, preview.WouldFreeBytes)
	}
	report := x.mustCleanup(t, true)
	if len(report.Items) != 3 || report.Unlisted != 3 || report.Archived != 5 || report.Skipped != 1 || report.FreedBytes != 15 || report.WouldArchive != 0 {
		t.Fatalf("run: %d items, unlisted %d, archived %d, skipped %d, freed %d, would_archive %d", len(report.Items), report.Unlisted, report.Archived, report.Skipped, report.FreedBytes, report.WouldArchive)
	}
}

// Verifying a restore only reads Janitor's state: the database file is
// byte-identical afterwards, also when it predates the scratch receipts
// (schema 12), which simply holds no scratch runs and is never migrated.
func TestScratchRestoreVerifyLeavesStateUntouched(t *testing.T) {
	x := newScratchFixture(t)
	x.entry(t, "project", map[string]string{"notes.txt": "hello\n"})
	report := x.mustCleanup(t, true)
	dbPath := x.paths(t).DatabaseFile
	before := fileDigest(t, dbPath)
	if out, stderr, code := x.run(t, "scratch", "restore", report.RunID, "project"); code != ExitOK {
		t.Fatalf("verify: exit=%d %s %s", code, out, stderr)
	}
	if after := fileDigest(t, dbPath); after != before {
		t.Fatalf("a verify-only restore changed the database:\n before %s\n after  %s", before, after)
	}

	db, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{"DROP TABLE scratch_deletions", "DROP TABLE scratch_runs", "DELETE FROM schema_migrations WHERE version >= 13", "PRAGMA user_version = 12", "PRAGMA wal_checkpoint(TRUNCATE)"} {
		if _, err := db.Exec(statement); err != nil {
			_ = db.Close()
			t.Fatalf("%s: %v", statement, err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	before = fileDigest(t, dbPath)
	out, stderr, code := x.run(t, "scratch", "restore", report.RunID, "project")
	if code == ExitOK || !strings.Contains(stderr, "archived no entry") {
		t.Fatalf("verify against a schema-12 database: exit=%d %s %s", code, out, stderr)
	}
	if after := fileDigest(t, dbPath); after != before || userVersion(t, dbPath) != 12 {
		t.Fatalf("a verify-only restore migrated or changed a schema-12 database (version %d)", userVersion(t, dbPath))
	}
}

// A writing restore serializes with apply and scratch runs on the state-dir
// lock; a verify-only restore needs no lock.
func TestScratchRestoreTakesTheLockOnlyWhenWriting(t *testing.T) {
	x := newScratchFixture(t)
	dir := x.entry(t, "project", map[string]string{"notes.txt": "hello\n"})
	report := x.mustCleanup(t, true)
	unlock, err := lockApply(context.Background(), x.paths(t).StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if out, stderr, code := x.run(t, "scratch", "restore", report.RunID, "project"); code != ExitOK {
		unlock()
		t.Fatalf("verify while locked: exit=%d %s %s", code, out, stderr)
	}
	out, stderr, code := x.run(t, "scratch", "restore", report.RunID, "project", "--dry-run=false", "--confirm")
	unlock()
	if code == ExitOK || !strings.Contains(stderr, "apply or restore is active") || exists(t, dir) {
		t.Fatalf("restore while another mutation holds the lock: exit=%d %s %s (restored=%v)", code, out, stderr, exists(t, dir))
	}
	if out, stderr, code := x.run(t, "scratch", "restore", report.RunID, "project", "--dry-run=false", "--confirm"); code != ExitOK || !exists(t, dir) {
		t.Fatalf("restore after the lock is released: exit=%d %s %s", code, out, stderr)
	}
}

// Jarvis 415456: build scratch such as /tmp/go-build* is worthless once its
// build exits; with regenerable_idle a regenerable entry is deleted after
// that shorter idle while everything else still waits for idle.
func TestScratchRegenerableIdleIsShorterOnlyForRegenerableEntries(t *testing.T) {
	x := newScratchFixture(t)
	x.options = "    regenerable_idle: 2h\n"
	x.write(t)
	regen := x.entry(t, "go-build123", map[string]string{"b/c.a": "object\n"})
	plain := x.entry(t, "plain", map[string]string{"report.txt": "payload\n"})
	// 3h after creation: past regenerable_idle (2h), short of idle (24h).
	x.shift(t, 3*time.Hour)
	preview := x.mustCleanup(t, false)
	if got := scratchStatus(t, preview, "go-build123"); got.Status != scratchWouldDelete {
		t.Fatalf("regenerable entry past regenerable_idle: %+v", got)
	}
	if got := scratchStatus(t, preview, "plain"); got.Status != scratchKept {
		t.Fatalf("non-regenerable entry used the shorter idle: %+v", got)
	}
	x.mustCleanup(t, true)
	if exists(t, regen) || !exists(t, plain) {
		t.Fatalf("after the run: regenerable kept=%v plain kept=%v", exists(t, regen), exists(t, plain))
	}
	// 1h after creation the regenerable entry is still too fresh.
	young := x.entry(t, "go-build456", map[string]string{"b/c.a": "object\n"})
	x.shift(t, time.Hour)
	if got := scratchStatus(t, x.mustCleanup(t, false), "go-build456"); got.Status != scratchKept {
		t.Fatalf("regenerable entry younger than regenerable_idle: %+v", got)
	}
	if !exists(t, young) {
		t.Fatal("young regenerable entry removed by a preview")
	}
}

// regenerable_idle below one hour is rejected, so a build that pauses
// between steps is not swept mid-run.
func TestScratchRegenerableIdleHasAFloor(t *testing.T) {
	x := newScratchFixture(t)
	x.options = "    regenerable_idle: 10m\n"
	x.write(t)
	out, stderr, code := x.run(t, "--format", "json", "policy", "check")
	if code == ExitOK || !strings.Contains(out+stderr, "regenerable_idle: must be at least 1h") {
		t.Fatalf("10m regenerable_idle not rejected by the floor: %d %s %s", code, out, stderr)
	}
}

// Review of #174: a regenerable_idle that is withdrawn or raised after an
// entry was selected must stop its deletion; the threshold is judged by
// the policy loaded immediately before deletion.
func TestScratchRegenerableIdleIsRecheckedBeforeDeletion(t *testing.T) {
	for name, later := range map[string]string{"withdrawn": "", "raised": "    regenerable_idle: 6h\n"} {
		t.Run(name, func(t *testing.T) {
			x := newScratchFixture(t)
			x.options = "    regenerable_idle: 2h\n"
			x.write(t)
			regen := x.entry(t, "go-build123", map[string]string{"b/c.a": "object\n"})
			x.shift(t, 3*time.Hour)
			saved := scratchBeforeDeletion
			scratchBeforeDeletion = func() {
				x.options = later
				x.write(t)
			}
			defer func() { scratchBeforeDeletion = saved }()
			report := x.mustCleanup(t, true)
			if !exists(t, regen) {
				t.Fatalf("deleted under a regenerable_idle %s mid-run", name)
			}
			if got := scratchStatus(t, report, "go-build123"); got.Status != scratchKept {
				t.Fatalf("want kept, got %+v", got)
			}
		})
	}
}

// Jarvis 415567: between full sweeps, regenerable_every runs a pass that
// only deletes regenerable entries. It archives nothing, keeps every other
// entry however idle, and does not count as a full sweep.
func TestScratchRegenerablePassDeletesOnlyRegenerableEntries(t *testing.T) {
	x := newScratchFixture(t)
	x.options = "    regenerable_idle: 2h\n    regenerable_every: 1h\n"
	x.write(t)
	regen := x.entry(t, "go-build123", map[string]string{"b/c.a": "object\n"})
	plain := x.entry(t, "plain", map[string]string{"report.txt": "payload\n"})
	// Older than every idle, so a full sweep would archive plain.
	x.shift(t, 100*time.Hour)
	sink := &watchSink{reports: make(chan watchReport, 8)}
	e := &env{opts: &globalOpts{format: "json"}, stdout: sink, stderr: io.Discard, lookup: config.MapLookup(x.env)}
	paths, err := e.resolvePaths()
	if err != nil {
		t.Fatal(err)
	}
	policy, err := e.loadPolicy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- scratchRegenerableLoop(ctx, e, paths, policy) }()
	var report watchReport
	select {
	case report = <-sink.reports:
	case err := <-done:
		t.Fatalf("loop exited: %v", err)
	case <-time.After(20 * time.Second):
		t.Fatal("no regenerable pass report")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if report.Reason != "scratch_regenerable" || len(report.ScratchCleanup) != 1 {
		t.Fatalf("unexpected report: %+v", report)
	}
	run := report.ScratchCleanup[0]
	if run.Archive != nil {
		t.Fatalf("regenerable pass made an archive: %+v", run.Archive)
	}
	if exists(t, regen) || !exists(t, plain) {
		t.Fatalf("after the pass: regenerable kept=%v plain kept=%v", exists(t, regen), exists(t, plain))
	}
	scratch, _ := policy.ScratchCleanupFor(x.scratch)
	if due, _, err := scratchDue(context.Background(), paths, scratch, scratchNow()); err != nil || !due {
		t.Fatalf("a regenerable pass reset the full sweep's cadence: due=%v err=%v", due, err)
	}
}

// regenerable_every needs regenerable_idle, and has the same 1h floor.
func TestScratchRegenerableEveryValidation(t *testing.T) {
	for options, want := range map[string]string{
		"    regenerable_every: 1h\n":                            "regenerable_every: requires regenerable_idle",
		"    regenerable_idle: 2h\n    regenerable_every: 10m\n": "regenerable_every: must be at least 1h",
	} {
		x := newScratchFixture(t)
		x.options = options
		x.write(t)
		out, stderr, code := x.run(t, "--format", "json", "policy", "check")
		if code == ExitOK || !strings.Contains(out+stderr, want) {
			t.Errorf("%q: want %q, got exit=%d %s %s", options, want, code, out, stderr)
		}
	}
}
