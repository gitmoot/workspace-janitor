package config

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/gitmoot/workspace-janitor/internal/core"
	"github.com/gitmoot/workspace-janitor/internal/noentry"
	"gopkg.in/yaml.v3"
)

// PolicyVersion is the only policy document version this build understands.
// A document with a different version is rejected rather than guessed at.
const PolicyVersion = 1

const openRouterSystemOneEndpoint = "https://openrouter.ai/api/v1/systemone"

// Duration is a YAML/JSON duration written in Go syntax, for example "5s".
type Duration time.Duration

// Duration returns the underlying duration.
func (d Duration) Duration() time.Duration { return time.Duration(d) }

// String renders the duration in Go syntax.
func (d Duration) String() string { return time.Duration(d).String() }

// UnmarshalYAML decodes a duration string, rejecting non-scalar nodes.
func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.ScalarNode {
		return fmt.Errorf("line %d: duration must be a string such as \"5s\"", value.Line)
	}
	parsed, err := time.ParseDuration(value.Value)
	if err != nil {
		return fmt.Errorf("line %d: invalid duration %q: use Go syntax such as \"5s\" or \"2m\"", value.Line, value.Value)
	}
	*d = Duration(parsed)
	return nil
}

// MarshalYAML renders the duration as a string.
func (d Duration) MarshalYAML() (any, error) { return d.String(), nil }

// MarshalJSON renders the duration as a string, keeping JSON output readable
// and stable instead of emitting raw nanoseconds.
func (d Duration) MarshalJSON() ([]byte, error) { return core.MarshalJSON(d.String()) }

// UnmarshalJSON decodes a duration string.
func (d *Duration) UnmarshalJSON(data []byte) error {
	var s string
	if err := yaml.Unmarshal(data, &s); err != nil {
		return err
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q", s)
	}
	*d = Duration(parsed)
	return nil
}

// Root is one discovery root.
type Root struct {
	Path            string `yaml:"path" json:"path"`
	MaxDepth        int    `yaml:"max_depth" json:"max_depth"`
	FollowSymlinks  bool   `yaml:"follow_symlinks" json:"follow_symlinks"`
	CrossFilesystem bool   `yaml:"cross_filesystem" json:"cross_filesystem"`
	ReportOnly      bool   `yaml:"report_only" json:"report_only"`
	// ArchiveOnly is report-only for every ordinary rule, but lets an
	// owner-approved archive category archive a direct child with a verified
	// copy, then quarantine and expire exactly that archived tree.
	ArchiveOnly bool `yaml:"archive_only" json:"archive_only"`
	// ReportNewEntries lists, in the inventory report, the root's direct
	// children that are absent from the comparable previous deep scan, with
	// best-effort creator attribution. It is information only, like owners:
	// it cannot move a decision, so the plan's policy digest leaves it out.
	ReportNewEntries bool `yaml:"report_new_entries" json:"report_new_entries,omitempty"`
}

// Protect lists paths and name patterns that may never be mutated.
type Protect struct {
	Paths        []string `yaml:"paths" json:"paths"`
	NamePatterns []string `yaml:"name_patterns" json:"name_patterns"`
	// NeverEnter lists directories no scan may open, list or measure: only
	// their own lstat is taken. Each one is also a protected path.
	NeverEnter []string `yaml:"never_enter,omitempty" json:"never_enter,omitempty"`
	// PublishedNameMatches decides whether a name_patterns match on a file
	// that Git tracks, unmodified, at a published HEAD still blocks
	// whole-worktree quarantine and workspace archiving. Empty or "refuse"
	// (the default) blocks; "allow" records the match as evidence instead.
	// Untracked, ignored, modified or unpublished matches always block.
	PublishedNameMatches string `yaml:"published_name_matches,omitempty" json:"published_name_matches,omitempty"`

	// guard is NeverEnter resolved when the policy was loaded, so that every
	// part of one run holds the same directories.
	guard *noentry.Guard
}

// Guard is what every walker asks before it opens a directory.
func (p Protect) Guard() noentry.Guard {
	if p.guard != nil {
		return *p.guard
	}
	return noentry.New(p.NeverEnter)
}

// Values of protect.published_name_matches.
const (
	PublishedNameMatchesRefuse = "refuse"
	PublishedNameMatchesAllow  = "allow"
)

// AllowsPublishedNameMatches reports whether a protected-name match on a
// tracked, unmodified, published file is resolved rather than blocking.
func (p Protect) AllowsPublishedNameMatches() bool {
	return p.PublishedNameMatches == PublishedNameMatchesAllow
}

// RetentionPolicy configures quarantine retention.
type RetentionPolicy struct {
	Default core.Retention `yaml:"default" json:"default"`
	// Archived, when set, replaces Default for quarantined items whose
	// receipt records a verified archive of their content (a workspace
	// archive binding, or an omp_session_artifacts batch). Expiry applies
	// the current value to existing receipts as well. Unset, such receipts
	// keep the retention they were quarantined with (Default).
	Archived      core.Retention `yaml:"archived" json:"archived,omitempty"`
	QuarantineDir string         `yaml:"quarantine_dir" json:"quarantine_dir"`
	// DeleteEnabled is an explicit policy opt-in. Expiry alone never deletes.
	DeleteEnabled bool `yaml:"delete_enabled" json:"delete_enabled"`
}

// CacheRule declares a known regenerable cache location.
type CacheRule struct {
	Name      string          `yaml:"name" json:"name"`
	Path      string          `yaml:"path" json:"path"`
	Action    core.ActionKind `yaml:"action" json:"action"`
	Retention core.Retention  `yaml:"retention" json:"retention"`
	// MaxBytes is the largest logical cache size permitted before this rule
	// proposes its action. TTL requires every observed child to be older.
	MaxBytes int64    `yaml:"max_bytes" json:"max_bytes"`
	TTL      Duration `yaml:"ttl" json:"ttl"`
	// Dedicated is an explicit operator assertion that this exact cache root
	// is exclusively owned and idle for an irreversible official prune.
	Dedicated      bool          `yaml:"dedicated" json:"dedicated"`
	OfficialBinary string        `yaml:"official_binary" json:"official_binary"`
	Recovery       CacheRecovery `yaml:"recovery" json:"recovery"`
}

// SizeBounded reports whether the rule bounds a regenerable cache by size
// alone: action quarantine, a max_bytes bound and no ttl. The low-disk
// trigger runs only these rules.
func (r CacheRule) SizeBounded() bool {
	return r.Action == core.ActionQuarantine && r.MaxBytes > 0 && r.TTL == 0
}

// CacheRecovery is an owner's explicit scoped authority for automatic official
// pruning. A failed/interrupted attempt requires a new approval before retry.
type CacheRecovery struct {
	Owner         string   `yaml:"owner" json:"owner"`
	Approval      string   `yaml:"approval" json:"approval"`
	RebuildCost   string   `yaml:"rebuild_cost" json:"rebuild_cost"`
	MaxPruneBytes int64    `yaml:"max_prune_bytes" json:"max_prune_bytes"`
	MinIdle       Duration `yaml:"min_idle" json:"min_idle"`
}

// GitmootPolicy locates Gitmoot's own lifecycle ledger. Its managed tree is
// always protected from generic filesystem cleanup, even if the DB is absent.
type GitmootPolicy struct {
	Home     string `yaml:"home" json:"home"`
	Database string `yaml:"database" json:"database"`
}

// JevPolicy configures the optional model classifier. It is disabled by
// default: the tool must be fully useful with no credentials and no network.
//
// Credentials are bring-your-own and never live in the policy document: the
// policy names the environment variable that holds the key, and the key is
// read at run time. A policy file can therefore be shared, committed, or
// shown in full without exposing a secret.
type JevPolicy struct {
	Enabled bool `yaml:"enabled" json:"enabled"`
	// Model is sent to OpenRouter's System One endpoint. Pin a versioned
	// ID so cache entries and confidence thresholds do not silently
	// follow an alias to a different model.
	Model string `yaml:"model" json:"model"`
	// Endpoint is OpenRouter's System One endpoint. Loopback is accepted
	// for isolated fixture tests, never a different hosted provider.
	Endpoint string `yaml:"endpoint" json:"endpoint"`
	// APIKeyEnv names the environment variable holding the API key.
	APIKeyEnv string `yaml:"api_key_env" json:"api_key_env"`
	// MaxBatch caps how many entries share one request.
	MaxBatch int `yaml:"max_batch" json:"max_batch"`
	// MaxStateTokens caps the estimated size of one request's state,
	// kept below the model's per-request limit with room for questions.
	MaxStateTokens int `yaml:"max_state_tokens" json:"max_state_tokens"`
	// Timeout bounds one HTTP attempt.
	Timeout Duration `yaml:"timeout" json:"timeout"`
	// MaxRetries bounds retries of a retryable failure (429, 529, 5xx,
	// timeout). Other failures are not retried.
	MaxRetries int `yaml:"max_retries" json:"max_retries"`
	// MinInterval spaces consecutive requests, a client-side rate limit.
	MinInterval Duration `yaml:"min_interval" json:"min_interval"`
	// BreakerFailures is how many consecutive failed requests open the
	// circuit breaker for the rest of the run.
	BreakerFailures int `yaml:"breaker_failures" json:"breaker_failures"`
	// MinConfidence is the lowest answer confidence acted on; anything
	// less becomes investigate.
	MinConfidence float64 `yaml:"min_confidence" json:"min_confidence"`
	// MaxUnsafe is the highest unsafe-to-remove probability tolerated;
	// anything more becomes investigate.
	MaxUnsafe float64 `yaml:"max_unsafe" json:"max_unsafe"`
	// PricePerMTokUSD estimates cost from reported input tokens using the
	// configured rate. It is an estimate, not the provider's billed total.
	PricePerMTokUSD float64 `yaml:"price_per_mtok_usd" json:"price_per_mtok_usd"`
	// CacheTTL bounds how long a cached decision is reused.
	CacheTTL Duration `yaml:"cache_ttl" json:"cache_ttl"`
	// RedactSegments are path segments replaced before anything is sent.
	RedactSegments []string `yaml:"redact_segments" json:"redact_segments"`
}

// Limits bounds collection work so one slow repository, one enormous
// directory, or one hung command cannot stall or unbound a scan.
type Limits struct {
	GitTimeout         Duration `yaml:"git_timeout" json:"git_timeout"`
	CommandTimeout     Duration `yaml:"command_timeout" json:"command_timeout"`
	MaxEntries         int      `yaml:"max_entries" json:"max_entries"`
	MaxDirEntries      int      `yaml:"max_dir_entries" json:"max_dir_entries"`
	DeepSizeMaxEntries int      `yaml:"deep_size_max_entries" json:"deep_size_max_entries"`
	DeepSizeMaxDepth   int      `yaml:"deep_size_max_depth" json:"deep_size_max_depth"`
	// DependentIndexMaxEntries bounds the one dependent-index walk an archive
	// category run (or a binding of category archives) makes over the
	// inventory roots; exceeding it refuses every category item.
	DependentIndexMaxEntries int `yaml:"dependent_index_max_entries" json:"dependent_index_max_entries"`
	// ArchiveVerifyTimeout bounds each full workspace archive verification
	// (before a quarantine move and before expiry), independently of
	// CommandTimeout. One that runs out of it is deferred to a later cycle.
	ArchiveVerifyTimeout Duration `yaml:"archive_verify_timeout" json:"archive_verify_timeout"`
}

// Collectors selects which evidence collectors run and where the reference
// collectors look. Every location is explicit so a scan can be pointed at a
// fixture tree instead of the real system.
type Collectors struct {
	DeepSize    bool     `yaml:"deep_size" json:"deep_size"`
	Git         bool     `yaml:"git" json:"git"`
	Processes   bool     `yaml:"processes" json:"processes"`
	Services    bool     `yaml:"services" json:"services"`
	ProcRoot    string   `yaml:"proc_root" json:"proc_root"`
	SystemdDirs []string `yaml:"systemd_dirs" json:"systemd_dirs"`
	CronPaths   []string `yaml:"cron_paths" json:"cron_paths"`
	PM2Dumps    []string `yaml:"pm2_dumps" json:"pm2_dumps"`
	// ConfigFiles are configuration files (TOML, YAML, INI and similar)
	// whose absolute-path values name paths that a service uses, such as
	// gitmoot's remote_exec binaries. Every absolute path outside a comment
	// line is a blocking service reference.
	ConfigFiles []string `yaml:"config_files" json:"config_files"`
	// StagehandDirs hold stagehand pipeline specs (*.yaml, *.yml); every
	// absolute path in a spec is a blocking service reference.
	StagehandDirs []string `yaml:"stagehand_dirs" json:"stagehand_dirs"`
	// StagehandStateDir is stagehand's state directory; $STAGEHAND_WORK in
	// a spec is a run's work directory under it.
	StagehandStateDir string `yaml:"stagehand_state_dir" json:"stagehand_state_dir"`
	// DockerSocket is the Docker Engine API socket; every container's
	// compose project directory, compose and environment files and bind
	// mount sources are blocking service references. Empty disables it.
	DockerSocket string `yaml:"docker_socket" json:"docker_socket"`
	// Herdr, when set, asks herdr which OMP session each live agent resumes
	// (owner, 2026-11-18) and which directory each seat works in: neither is
	// ever archived, quarantined or expired. Herdr configured but not
	// answering leaves every path that HerdrCollector.NeedsAnswer names
	// unknown.
	Herdr *HerdrCollector `yaml:"herdr" json:"herdr,omitempty"`
}

// HerdrCollector names the herdr binary and the OMP session stores whose
// sessions its live agents protect.
type HerdrCollector struct {
	// Binary is the absolute path of herdr; it runs as
	// "<binary> agent list --json", without a shell.
	Binary string `yaml:"binary" json:"binary"`
	// SessionRoots are the OMP session stores (".../.omp/agent/sessions")
	// the guard covers.
	SessionRoots []string `yaml:"session_roots" json:"session_roots"`
	// stores holds the store each session root resolves to (ResolveRoots);
	// unknown is set when one could not be resolved to a single identity.
	stores   []string
	unknown  bool
	resolved bool
}

// ResolveRoots records the store of each session root: the path all its
// symlinks resolve to (of its deepest existing ancestor while it is
// absent). Coverage and herdr references compare resolved paths, so a
// session is one identity whichever spelling (an inventory root, a category
// root, herdr's own path) reaches it. A root that cannot be resolved to one
// identity (ResolvePath) makes every path reach a store, so herdr must
// answer before anything moves.
func (h *HerdrCollector) ResolveRoots() {
	h.stores, h.unknown, h.resolved = make([]string, len(h.SessionRoots)), false, true
	for i, root := range h.SessionRoots {
		real, ok := ResolvePath(root)
		h.stores[i], h.unknown = real, h.unknown || !ok
	}
}

// WithRoots is a copy of h whose session roots are h's followed by roots,
// resolved together (ResolveRoots), so the added roots and the stores they
// resolve to never disagree. h is unchanged.
func (h *HerdrCollector) WithRoots(roots ...string) *HerdrCollector {
	scope := &HerdrCollector{Binary: h.Binary, SessionRoots: append(slices.Clone(h.SessionRoots), roots...)}
	scope.ResolveRoots()
	return scope
}

// resolution returns the resolved stores and whether any is unknown. A
// collector built outside policy loading resolves them on each call.
func (h *HerdrCollector) resolution() ([]string, bool) {
	if h.resolved {
		return h.stores, h.unknown
	}
	resolved := *h
	resolved.ResolveRoots()
	return resolved.stores, resolved.unknown
}

// Stores returns the resolved store of each session root, in SessionRoots
// order.
func (h *HerdrCollector) Stores() []string {
	stores, _ := h.resolution()
	return stores
}

// CoversReal reports whether real, a resolved path, is or lies in a
// session store.
func (h *HerdrCollector) CoversReal(real string) bool {
	return slices.ContainsFunc(h.Stores(), func(store string) bool { return core.PathWithin(real, store) })
}

// Reaches is the one rule for whether moving path could move a live
// session, so herdr must answer first: path lies in a session store, or it
// is a real directory (realDir; a symlink moves only itself) that holds
// one. Path need not exist (an expired receipt's original pathname). A nil
// collector reaches nothing.
func (h *HerdrCollector) Reaches(path string, realDir bool) bool {
	return h != nil && h.ReachesReal(RealParent(path), realDir)
}

// ReachesReal is Reaches for real, a path already resolved (RealParent).
// With a store of unknown identity every path reaches one (fail closed).
func (h *HerdrCollector) ReachesReal(real string, realDir bool) bool {
	stores, unknown := h.resolution()
	return unknown || h.CoversReal(real) || realDir && slices.ContainsFunc(stores, func(store string) bool {
		return store != real && core.PathWithin(store, real)
	})
}

// NeedsAnswer is the one rule for whether path, of the given kind, may be
// archived, moved or deleted only once herdr has answered: a directory or a
// symlink may be or hold a configured seat's working directory, and anything
// in a session store may be a live session. A regular or special file
// elsewhere is neither, and any other kind needs the answer. A nil collector
// needs none.
func (h *HerdrCollector) NeedsAnswer(path string, kind core.EntryKind) bool {
	return h != nil && h.NeedsAnswerReal(RealParent(path), kind)
}

// NeedsAnswerReal is NeedsAnswer for real, a path already resolved
// (RealParent).
func (h *HerdrCollector) NeedsAnswerReal(real string, kind core.EntryKind) bool {
	return kind != core.EntryKindFile && kind != core.EntryKindSpecial || h.ReachesReal(real, false)
}

// maxRealPathLinks bounds how many symlinks ResolvePath follows.
const maxRealPathLinks = 40

// RealPath is ResolvePath without its certainty: path as spelled when it
// cannot be resolved.
func RealPath(path string) string {
	real, _ := ResolvePath(path)
	return real
}

// ResolvePath resolves every symlink of path the way the kernel would,
// component by component: a symlink's target is read against the already
// resolved directory holding it, and ".." steps out of that resolved
// directory, never out of a spelled one. A dangling symlink (a session
// store whose target was moved into quarantine) is followed to where it
// points, so the store keeps its identity while its target is absent; from
// the first absent component on, the rest is appended as spelled. ok is
// false when that reading is not the filesystem's: ".." after an absent
// component, a non-directory inside the path, an unreadable component, or
// more than maxRealPathLinks links; real is then path as spelled.
func ResolvePath(path string) (real string, ok bool) {
	path = filepath.Clean(path)
	if real, err := filepath.EvalSymlinks(path); err == nil {
		return real, true
	}
	if !filepath.IsAbs(path) {
		return path, false
	}
	pending := strings.Split(path, string(filepath.Separator))
	resolved, links := string(filepath.Separator), maxRealPathLinks
	for len(pending) > 0 {
		name := pending[0]
		pending = pending[1:]
		switch name {
		case "", ".":
			continue
		case "..":
			resolved = filepath.Dir(resolved)
			continue
		}
		next := filepath.Join(resolved, name)
		info, err := os.Lstat(next)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			if slices.Contains(pending, "..") {
				return path, false
			}
			return filepath.Join(append([]string{next}, pending...)...), true
		case err != nil:
			return path, false
		case info.Mode()&fs.ModeSymlink != 0:
			target, err := os.Readlink(next)
			if links--; err != nil || links < 0 {
				return path, false
			}
			if filepath.IsAbs(target) {
				resolved = string(filepath.Separator)
			}
			pending = append(strings.Split(target, string(filepath.Separator)), pending...)
		case !info.IsDir() && len(pending) > 0:
			return path, false
		default:
			resolved = next
		}
	}
	return resolved, true
}

// RealParent is path with its directory resolved (RealPath) and its own
// name kept: moving a symlink never moves what it points to.
func RealParent(path string) string {
	path = filepath.Clean(path)
	if dir := filepath.Dir(path); dir != path {
		return filepath.Join(RealPath(dir), filepath.Base(path))
	}
	return path
}

// CanonicalRoot declares where entries of a class are supposed to live.
// An entry of that class found elsewhere is a relocation candidate, never a
// deletion candidate.
type CanonicalRoot struct {
	Class core.ArtifactClass `yaml:"class" json:"class"`
	Path  string             `yaml:"path" json:"path"`
}

// Classification supplies the name-based signals the planner uses to sort
// paths into the built-in classes. Every list is matched against the base
// name with filepath.Match semantics.
type Classification struct {
	// ProjectMarkers are entries that mark a directory as a real project,
	// for example "go.mod" or ".git".
	//
	// Unlike every other list here these are literal file names, not
	// patterns: the collector detects them with one lstat each, which is
	// what keeps a default scan a metadata-only pass. A glob is rejected
	// rather than accepted and silently ignored.
	ProjectMarkers []string `yaml:"project_markers" json:"project_markers"`
	// WorktreeMarkers name directories that are task worktrees rather than
	// primary checkouts.
	WorktreeMarkers []string `yaml:"worktree_markers" json:"worktree_markers"`
	// GeneratedNames are regenerable build outputs.
	GeneratedNames []string `yaml:"generated_names" json:"generated_names"`
	// CacheNames are tool caches.
	CacheNames []string `yaml:"cache_names" json:"cache_names"`
	// BackupNames are archives and backups, which are kept by default.
	BackupNames []string `yaml:"backup_names" json:"backup_names"`
	// OperationalNames are the operator's own tooling, which is kept.
	OperationalNames []string `yaml:"operational_names" json:"operational_names"`
	// EvidenceNames are durable records that must never be cleaned up.
	EvidenceNames []string `yaml:"evidence_names" json:"evidence_names"`
}

// Ownership configures how foreign-owned entries are treated.
type Ownership struct {
	// InvestigateForeignOwner sends entries owned by another user to
	// investigate rather than proposing any mutation.
	InvestigateForeignOwner bool `yaml:"investigate_foreign_owner" json:"investigate_foreign_owner"`
	// ExpectedUID is the owner the planner expects. Zero disables the
	// check: root owns uid 0, so treating it as "unset" and as "expect
	// root" cannot both be true, and disabling is the honest reading of an
	// absent field.
	ExpectedUID uint32 `yaml:"expected_uid" json:"expected_uid"`
}

// Safety configures the destination checks of the safety engine.
//
// Nothing here can disable a core invariant: the engine's protections are
// not configurable, and switching them off would require a separately named
// unsafe build mode, which this release does not provide.
type Safety struct {
	// MinFreeBytes is the headroom that must remain on the destination
	// filesystem after a quarantine.
	MinFreeBytes int64 `yaml:"min_free_bytes" json:"min_free_bytes"`
	// AllowCrossFilesystemQuarantine permits a destination on another
	// filesystem, which turns an atomic rename into a copy and delete.
	AllowCrossFilesystemQuarantine bool `yaml:"allow_cross_filesystem_quarantine" json:"allow_cross_filesystem_quarantine"`
}

// Prevention configures read-only background scans and disk alerts. Expiry
// remains a separate opt-in on top of retention.delete_enabled.
type Prevention struct {
	DeepInterval   Duration `yaml:"deep_interval" json:"deep_interval"`
	MinFreeBytes   int64    `yaml:"min_free_bytes" json:"min_free_bytes"`
	MinFreePercent int      `yaml:"min_free_percent" json:"min_free_percent"`
	AlertInterval  Duration `yaml:"alert_interval" json:"alert_interval"`
	AutoExpire     bool     `yaml:"auto_expire" json:"auto_expire"`
	// AutoQuarantine lets the daily cycle plan from rules alone and move
	// every quarantine action the safety engine allows, without an operator
	// approving each one. Quarantine stays restorable until expiry.
	AutoQuarantine   bool             `yaml:"auto_quarantine" json:"auto_quarantine"`
	CapacityInterval Duration         `yaml:"capacity_interval" json:"capacity_interval"`
	Targets          []CapacityTarget `yaml:"targets" json:"targets"`
	Recovery         RecoveryPolicy   `yaml:"recovery" json:"recovery"`
	// CacheTrims are owner-approved standing trims of live shared build
	// caches, run by each cycle with the cache's official command.
	CacheTrims []CacheTrim `yaml:"cache_trims" json:"cache_trims"`
	// CacheTrimInterval is how often the watcher re-checks the cache trims
	// between daily cycles. Each check trims only a cache over its bound.
	CacheTrimInterval Duration `yaml:"cache_trim_interval" json:"cache_trim_interval"`
	// LowDisk runs the rebuildable-cache trims and size-bounded cache rules
	// from the watcher as soon as free space on a volume drops below a
	// threshold, instead of waiting for the daily cycle.
	LowDisk LowDiskPolicy `yaml:"low_disk" json:"low_disk"`
	// NotifyCommand, when set, is run with one message appended as its last
	// argument when the watcher's capacity sample first finds a target
	// volume with fewer than NotifyBelowBytes available. Empty disables it.
	NotifyCommand []string `yaml:"notify_command,omitempty" json:"notify_command,omitempty"`
	// NotifyBelowBytes is the notification threshold. It is informational
	// only: it is not a capacity target, changes no capacity state or
	// admission hold, and is not part of the capacity policy hash.
	NotifyBelowBytes int64 `yaml:"notify_below_bytes,omitempty" json:"notify_below_bytes,omitempty"`
	// NotifyCooldown is the least time between two notify_command runs,
	// so free space hovering at the target cannot repeat the warning.
	NotifyCooldown Duration `yaml:"notify_cooldown" json:"notify_cooldown"`
	// NotifyTimeout bounds one notify_command run.
	NotifyTimeout Duration `yaml:"notify_timeout" json:"notify_timeout"`
	// History bounds the stored scan history beyond the scans live records
	// pin.
	History HistoryPolicy `yaml:"history" json:"history"`
}

// LowDiskPolicy is the watcher's low-disk trigger. While free space on the
// filesystem holding Path is below MinFreeBytes, the watcher runs, at most
// once per MinInterval and never while a cycle or apply holds its locks, the
// standing cache trims (every kind but docker-images) and the size-bounded
// cache rules (CacheRule.SizeBounded): their usual quarantine, and expiry of
// the receipts that quarantine created. Nothing else: no archives, no other
// quarantine, no other expiry. An empty Path disables it.
type LowDiskPolicy struct {
	Path          string   `yaml:"path" json:"path"`
	MinFreeBytes  int64    `yaml:"min_free_bytes" json:"min_free_bytes"`
	CheckInterval Duration `yaml:"check_interval" json:"check_interval"`
	MinInterval   Duration `yaml:"min_interval" json:"min_interval"`
}

// Enabled reports whether the low-disk trigger is configured.
func (l LowDiskPolicy) Enabled() bool { return l.Path != "" }

// InArchiveOnlyRoot reports whether path is, or lies inside, any archive_only
// root of policy. Protection follows this containment, never which root a
// scan happened to walk from, so overlapping or nested roots cannot bypass it.
func InArchiveOnlyRoot(policy *Policy, path string) bool {
	if policy == nil {
		return false
	}
	for _, root := range policy.Roots {
		if root.ArchiveOnly && core.PathWithin(path, root.Path) {
			return true
		}
	}
	return false
}

// DockerDataRoot is Docker's default data root. Validation checks a
// docker-builder or docker-images trim against it; before each run the trim
// asks the daemon for its actual data root and checks that too.
const DockerDataRoot = "/var/lib/docker"

// ContainerdDataRoot is containerd's default root. With the containerd image
// store (snapshotter) Docker keeps image content and layers there, so a
// docker-images trim is checked against it as well.
const ContainerdDataRoot = "/var/lib/containerd"

// TrimTarget is the directory a standing cache trim acts on, as far as
// policy alone can tell (Docker's default data root for the Docker kinds,
// the parent directory of a path_glob).
func (t CacheTrim) TrimTarget() string {
	if t.Kind == CacheTrimDockerBuilder || t.Kind == CacheTrimDockerImages {
		return DockerDataRoot
	}
	if t.Path == "" && t.PathGlob != "" {
		return filepath.Dir(t.PathGlob)
	}
	return t.Path
}

// GlobOverlaps reports whether a cargo-target path_glob trim could act at or
// around root: the glob's parent lies inside root, or root lies inside a
// directory the glob matches.
func (t CacheTrim) GlobOverlaps(root string) bool {
	parent := filepath.Dir(t.PathGlob)
	if core.PathWithin(parent, root) {
		return true
	}
	rel, err := filepath.Rel(parent, root)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return false
	}
	first, _, _ := strings.Cut(rel, string(filepath.Separator))
	matched, _ := filepath.Match(filepath.Base(t.PathGlob), first)
	return matched
}

// pathGlobProblem says why glob is not a usable cargo-target path_glob, or
// "" when it is: an absolute clean path whose last element is a
// filepath.Match pattern and whose parent directory is literal and not "/".
func pathGlobProblem(glob string) string {
	const meta = `*?[\`
	parent, base := filepath.Dir(glob), filepath.Base(glob)
	switch {
	case !core.IsCanonicalPath(glob):
		return "must be an absolute clean path"
	case parent == "/" || strings.ContainsAny(parent, meta):
		return "only its last element may be a pattern, under a literal directory other than /"
	case !strings.ContainsAny(base, meta):
		return "its last element must be a pattern; use path for one directory"
	}
	if _, err := filepath.Match(base, ""); err != nil {
		return "is not a valid pattern: " + err.Error()
	}
	return ""
}

// dockerImagePatternProblem says why pattern is not a usable docker-images
// keep pattern, or "" when it is: a repo:tag glob in path.Match syntax
// (e.g. phobos-workspace-mcp:*), with a non-empty repository and tag part
// and no digest or whitespace.
func dockerImagePatternProblem(pattern string) string {
	if strings.ContainsAny(pattern, " \t\r\n@") {
		return "must be a repo:tag pattern without whitespace or digest"
	}
	i := strings.LastIndex(pattern, ":")
	if i <= 0 || i < strings.LastIndex(pattern, "/") || i == len(pattern)-1 {
		return "must be a repo:tag pattern, for example phobos-workspace-mcp:*"
	}
	if _, err := path.Match(pattern, ""); err != nil {
		return "is not a valid glob: " + err.Error()
	}
	return ""
}

// ResolvesIntoArchiveOnlyRoot reports whether path, as written or with every
// symlink resolved, lies in or contains any archive_only root as written or
// resolved. It fails closed: a path or root that exists but cannot be
// resolved (for example an unsearchable ancestor) is an error, never a
// lexical guess. Only a path that does not exist is compared as written,
// since nothing can be removed through it. It touches the filesystem, so it
// is for one-off guards such as standing cache trims, not per-entry
// collection.
func ResolvesIntoArchiveOnlyRoot(policy *Policy, path string) (bool, error) {
	if policy == nil || path == "" {
		return false, nil
	}
	forms := func(p string) ([]string, error) {
		out := []string{filepath.Clean(p)}
		resolved, err := filepath.EvalSymlinks(p)
		switch {
		case err == nil:
			out = append(out, resolved)
		case errors.Is(err, fs.ErrNotExist):
		default:
			return nil, fmt.Errorf("resolve %s: %w", p, err)
		}
		return out, nil
	}
	targets, err := forms(path)
	if err != nil {
		return false, err
	}
	for _, root := range policy.Roots {
		if !root.ArchiveOnly {
			continue
		}
		roots, err := forms(root.Path)
		if err != nil {
			return false, fmt.Errorf("archive_only root: %w", err)
		}
		for _, r := range roots {
			for _, p := range targets {
				if core.PathsOverlap(p, r) {
					return true, nil
				}
			}
		}
	}
	return false, nil
}

// Supported cache trim kinds.
const (
	CacheTrimGoBuild       = "go-build"
	CacheTrimDockerBuilder = "docker-builder"
	CacheTrimDockerImages  = "docker-images"
	CacheTrimGoMod         = "go-mod"
	CacheTrimPnpmStore     = "pnpm-store"
	CacheTrimCargoTarget   = "cargo-target"
)

// DefaultCargoTargetIdle is a cargo-target trim's min_idle when unset.
const DefaultCargoTargetIdle = time.Hour

// MinDockerImageAge is the youngest min_age a docker-images trim accepts.
const MinDockerImageAge = 24 * time.Hour

// MaxDockerImageKeep bounds a docker-images trim's keep list.
const MaxDockerImageKeep = 64

// CacheTrim bounds one live shared cache with its official command. go-build
// runs `go clean -cache` for Path when its allocated size exceeds MaxBytes and
// no Go build is running; docker-builder runs `docker builder prune
// --max-used-space MaxBytes`, which removes only unused build cache and never
// images, containers or volumes, and only when no image build is running.
// docker-images removes, one non-forced `docker rmi --no-prune <id>` at a
// time, images with at most one tag that no container uses, that were neither
// created nor tagged within MinAge, that match no Keep pattern and that no
// container was created from within MinAge by the daemon's event history
// (which must reach back MinAge and name every image by ID), when Docker
// reports more than MaxBytes (if set) of reclaimable images and no image
// build or pull runs.
// go-mod runs `go clean -modcache` for Path, and pnpm-store runs `pnpm store
// prune` for Path, when its allocated size exceeds MaxBytes and no process
// using it runs.
// cargo-target runs no command: when the target directory's allocated size
// exceeds MaxBytes, no process uses it, no cargo build holds its locks and
// nothing in it changed within MinIdle, it removes what `cargo clean` would
// (each profile directory's contents, tmp's contents, .rustc_info.json) but
// keeps the directory, its CACHEDIR.TAG and cargo's lock files. A directory
// is a cargo target when it holds cargo's CACHEDIR.TAG or, without any
// CACHEDIR.TAG, cargo's layout: a profile directory (any top-level directory)
// holding a .cargo-lock. Instead of Path, a cargo-target trim may name PathGlob: every
// direct child of its parent directory matching its last element that is a
// cargo target is trimmed as if listed with Path, each under MaxBytes.
type CacheTrim struct {
	Kind     string `yaml:"kind" json:"kind"`
	Path     string `yaml:"path,omitempty" json:"path,omitempty"`
	PathGlob string `yaml:"path_glob,omitempty" json:"path_glob,omitempty"`
	Binary   string `yaml:"binary" json:"binary"`
	MaxBytes int64  `yaml:"max_bytes" json:"max_bytes"`
	// MinAge is docker-images only: images younger than this are kept.
	MinAge Duration `yaml:"min_age,omitempty" json:"min_age,omitempty"`
	// Keep is docker-images only: repo:tag glob patterns (path.Match
	// syntax, in Docker's short form) of images never removed.
	Keep []string `yaml:"keep,omitempty" json:"keep,omitempty"`
	// MinIdle is cargo-target only: the target directory is trimmed only
	// when nothing in its top two levels changed for this long.
	MinIdle Duration `yaml:"min_idle,omitempty" json:"min_idle,omitempty"`
}

// CapacityTarget names an inventory root whose filesystem needs headroom.
// Roots sharing a device use the strongest configured thresholds once.
type CapacityTarget struct {
	Path                string `yaml:"path" json:"path"`
	TargetFreeBytes     int64  `yaml:"target_free_bytes" json:"target_free_bytes"`
	ReserveFreeBytes    int64  `yaml:"reserve_free_bytes" json:"reserve_free_bytes"`
	RecoveryMarginBytes int64  `yaml:"recovery_margin_bytes" json:"recovery_margin_bytes"`
}

type RecoveryPolicy struct {
	Enabled    bool     `yaml:"enabled" json:"enabled"`
	MaxStores  int      `yaml:"max_stores" json:"max_stores"`
	MaxBytes   int64    `yaml:"max_bytes" json:"max_bytes"`
	Interval   Duration `yaml:"interval" json:"interval"`
	TimeBudget Duration `yaml:"time_budget" json:"time_budget"`
}

// HistoryPolicy bounds unpinned scan history: the newest KeepRecent scans and
// the newest completed scan of each of the last KeepDays UTC days are kept.
type HistoryPolicy struct {
	KeepRecent int `yaml:"keep_recent" json:"keep_recent"`
	KeepDays   int `yaml:"keep_days" json:"keep_days"`
}

// Policy is the validated policy document.
type Policy struct {
	Version         int                  `yaml:"version" json:"version"`
	Roots           []Root               `yaml:"roots" json:"roots"`
	Protect         Protect              `yaml:"protect" json:"protect"`
	Retention       RetentionPolicy      `yaml:"retention" json:"retention"`
	Caches          []CacheRule          `yaml:"caches" json:"caches"`
	EvidenceExports []EvidenceExportRule `yaml:"evidence_exports" json:"evidence_exports"`
	// WorkspaceArchives are opt-in, copy-only verified directory archives.
	WorkspaceArchives    []WorkspaceArchiveRule    `yaml:"workspace_archives" json:"workspace_archives"`
	WorkspaceArchiveKeep []WorkspaceArchiveKeep    `yaml:"workspace_archive_keep" json:"workspace_archive_keep"`
	SourceNameApprovals  *SourceNameApprovalPolicy `yaml:"source_name_approvals,omitempty" json:"source_name_approvals,omitempty"`
	Gitmoot              GitmootPolicy             `yaml:"gitmoot" json:"gitmoot"`
	Collectors           Collectors                `yaml:"collectors" json:"collectors"`
	Safety               Safety                    `yaml:"safety" json:"safety"`

	// WorkspaceArchiveCategories are opt-in, owner-approved categories whose
	// matching items Janitor archives itself; their pins live in its state.
	WorkspaceArchiveCategories []WorkspaceArchiveCategory `yaml:"workspace_archive_categories" json:"workspace_archive_categories"`

	// Report is the opt-in weekly stale-workspace report and its replies.
	Report StaleReport `yaml:"report" json:"report"`

	// ScratchCleanup lists opt-in scratch directories whose idle entries
	// Janitor archives (or, when regenerable, deletes) and removes.
	ScratchCleanup []ScratchCleanup `yaml:"scratch_cleanup" json:"scratch_cleanup"`

	// Owners names the decision owner role of arbitrary paths, for reports
	// and explanations only: the longest matching path wins. An owner never
	// approves, releases, protects or unprotects anything. It is left out of
	// the plan's policy digest (see plan.PolicyDigest) because it cannot
	// move a decision.
	Owners []OwnerRule `yaml:"owners" json:"owners,omitempty"`

	Prevention     Prevention      `yaml:"prevention" json:"prevention"`
	CanonicalRoots []CanonicalRoot `yaml:"canonical_roots" json:"canonical_roots"`
	Classification Classification  `yaml:"classification" json:"classification"`
	Ownership      Ownership       `yaml:"ownership" json:"ownership"`
	Jev            JevPolicy       `yaml:"jev" json:"jev"`
	Limits         Limits          `yaml:"limits" json:"limits"`

	// Source is where the policy came from: a file path, or "built-in
	// defaults". It is never settable from YAML.
	Source string `yaml:"-" json:"source"`
	// FromFile reports whether a policy file was found and parsed.
	FromFile bool `yaml:"-" json:"from_file"`
}

// DefaultPolicy returns the built-in policy for the given paths. It protects
// credential-bearing locations, enables no cache deletion rules, and leaves
// the model classifier off.
func DefaultPolicy(p Paths) Policy {
	policy := Policy{
		Version: PolicyVersion,
		Protect: Protect{
			NamePatterns: []string{
				"*.pem", "*.key", "*.kdbx", "id_rsa*", "id_ed25519*",
				".env", ".env.*", "*credentials*", "*.sqlite", "*.db",
			},
		},
		Retention: RetentionPolicy{
			Default:       core.Retention30Days,
			QuarantineDir: p.QuarantineDir,
		},
		Caches: []CacheRule{},
		Jev: JevPolicy{
			Enabled:   false,
			Model:     "~typesafe/jev-latest",
			Endpoint:  openRouterSystemOneEndpoint,
			APIKeyEnv: "OPENROUTER_API_KEY",
			MaxBatch:  20,
			// Jev on OpenRouter has a 32k context window. The request
			// budget is lower; 24k for state leaves room for questions.
			MaxStateTokens:  24000,
			Timeout:         Duration(20 * time.Second),
			MaxRetries:      2,
			MinInterval:     Duration(100 * time.Millisecond),
			BreakerFailures: 3,
			MinConfidence:   0.7,
			MaxUnsafe:       0.2,
			// Retain the configured input-token cost estimate across alias
			// updates; actual usage and resolved model are recorded separately.
			PricePerMTokUSD: 0.042,
			CacheTTL:        Duration(30 * 24 * time.Hour),
			RedactSegments:  []string{},
		},
		Collectors: Collectors{
			// Deep sizing is opt-in: a default scan must stay a top-level,
			// metadata-only pass.
			DeepSize:  false,
			Git:       true,
			Processes: true,
			Services:  true,
			ProcRoot:  "/proc",
			SystemdDirs: []string{
				"/etc/systemd/system",
				"/usr/lib/systemd/system",
			},
			CronPaths:         []string{"/etc/crontab", "/etc/cron.d"},
			PM2Dumps:          []string{},
			ConfigFiles:       []string{},
			StagehandDirs:     []string{"/etc/stagehand/pipelines"},
			StagehandStateDir: "/var/lib/stagehand",
			DockerSocket:      "/var/run/docker.sock",
		},
		Classification: Classification{
			ProjectMarkers:   []string{".git", "go.mod", "package.json", "Cargo.toml", "pyproject.toml"},
			WorktreeMarkers:  []string{"*-wt-*", "*.worktree", "worktrees"},
			GeneratedNames:   []string{"node_modules", "dist", "build", "target", ".venv", "__pycache__", ".next"},
			CacheNames:       []string{".cache", "*-cache", ".uv-cache", ".gradle", ".pytest_cache"},
			BackupNames:      []string{"*.bak", "*-backup", "backup", "backups", "*.tar.gz", "*.zip"},
			OperationalNames: []string{".gitmoot", "fleet-tools", ".ssh", ".config"},
			EvidenceNames:    []string{"evidence", "receipts", "incidents", "*-evidence"},
		},
		Ownership: Ownership{InvestigateForeignOwner: true},
		Safety: Safety{
			// One gibibyte of headroom: enough that a quarantine cannot be
			// the thing that fills the disk it is protecting.
			MinFreeBytes:                   1 << 30,
			AllowCrossFilesystemQuarantine: false,
		},
		Limits: Limits{
			GitTimeout:         Duration(5 * time.Second),
			CommandTimeout:     Duration(10 * time.Second),
			MaxEntries:         20000,
			MaxDirEntries:      5000,
			DeepSizeMaxEntries: 200000,
			DeepSizeMaxDepth:   16,

			DependentIndexMaxEntries: 20000000,
			ArchiveVerifyTimeout:     Duration(30 * time.Minute),
		},
		Prevention: Prevention{
			DeepInterval:      Duration(7 * 24 * time.Hour),
			MinFreePercent:    10,
			AlertInterval:     Duration(24 * time.Hour),
			CapacityInterval:  Duration(time.Minute),
			CacheTrimInterval: Duration(15 * time.Minute),
			LowDisk:           LowDiskPolicy{CheckInterval: Duration(time.Minute), MinInterval: Duration(30 * time.Minute)},
			NotifyCooldown:    Duration(6 * time.Hour),
			NotifyTimeout:     Duration(30 * time.Second),
			Recovery:          RecoveryPolicy{MaxStores: 1, MaxBytes: 1 << 30, Interval: Duration(24 * time.Hour), TimeBudget: Duration(time.Minute)},
			History:           HistoryPolicy{KeepRecent: 12, KeepDays: 14},
		},
		Report:   defaultStaleReport(),
		Source:   "built-in defaults",
		FromFile: false,
	}
	if p.Home != "" {
		policy.Gitmoot = GitmootPolicy{Home: filepath.Join(p.Home, ".gitmoot"),
			Database: filepath.Join(p.Home, ".gitmoot", "gitmoot.db")}
		policy.Roots = []Root{{Path: p.Home, MaxDepth: 1}}
		for _, rel := range []string{".ssh", ".gnupg", ".aws", ".kube", ".config"} {
			policy.Protect.Paths = append(policy.Protect.Paths, filepath.Join(p.Home, rel))
		}
		policy.Protect.Paths = append(policy.Protect.Paths, policy.Gitmoot.Home)
		policy.Collectors.SystemdDirs = append(policy.Collectors.SystemdDirs, filepath.Join(p.Home, ".config", "systemd", "user"))
		policy.Collectors.PM2Dumps = append(policy.Collectors.PM2Dumps, filepath.Join(p.Home, ".pm2", "dump.pm2"))
		policy.Collectors.ConfigFiles = append(policy.Collectors.ConfigFiles, filepath.Join(policy.Gitmoot.Home, "config.toml"))
	} else {
		policy.Roots = []Root{}
		policy.Protect.Paths = []string{}
	}
	// The tool's own state and quarantine are mutation boundaries: whatever a
	// scan root turns out to cover, they may never be acted on.
	for _, path := range []string{p.StateDir, p.QuarantineDir} {
		if path != "" {
			policy.Protect.Paths = append(policy.Protect.Paths, path)
		}
	}
	return policy
}

// clone deep-copies the policy so a decode over a defaults value can never
// mutate the defaults it started from.
func (p Policy) clone() Policy {
	out := p
	out.Roots = append([]Root(nil), p.Roots...)
	out.Protect.Paths = append([]string(nil), p.Protect.Paths...)
	out.Protect.NamePatterns = append([]string(nil), p.Protect.NamePatterns...)
	out.Protect.NeverEnter = append([]string(nil), p.Protect.NeverEnter...)
	out.Caches = append([]CacheRule(nil), p.Caches...)
	out.EvidenceExports = append([]EvidenceExportRule(nil), p.EvidenceExports...)
	out.WorkspaceArchives = append([]WorkspaceArchiveRule(nil), p.WorkspaceArchives...)
	for i := range out.WorkspaceArchives {
		out.WorkspaceArchives[i].DependentRoots = append([]string(nil), p.WorkspaceArchives[i].DependentRoots...)
	}
	out.WorkspaceArchiveKeep = append([]WorkspaceArchiveKeep(nil), p.WorkspaceArchiveKeep...)
	out.WorkspaceArchiveCategories = append([]WorkspaceArchiveCategory(nil), p.WorkspaceArchiveCategories...)
	for i := range out.WorkspaceArchiveCategories {
		out.WorkspaceArchiveCategories[i].Roots = append([]string(nil), p.WorkspaceArchiveCategories[i].Roots...)
	}
	out.Report.Roots = append([]string(nil), p.Report.Roots...)
	out.ScratchCleanup = append([]ScratchCleanup(nil), p.ScratchCleanup...)
	for i := range out.ScratchCleanup {
		out.ScratchCleanup[i].Skip = append([]string(nil), p.ScratchCleanup[i].Skip...)
		out.ScratchCleanup[i].Regenerable = append([]string(nil), p.ScratchCleanup[i].Regenerable...)
	}
	out.Owners = append([]OwnerRule(nil), p.Owners...)
	if p.SourceNameApprovals != nil {
		approvals := *p.SourceNameApprovals
		approvals.Reviewers = append([]string(nil), approvals.Reviewers...)
		approvals.Files = append([]SourceNameApproval(nil), approvals.Files...)
		out.SourceNameApprovals = &approvals
	}
	out.Prevention.Targets = append([]CapacityTarget(nil), p.Prevention.Targets...)
	out.Prevention.NotifyCommand = append([]string(nil), p.Prevention.NotifyCommand...)
	out.Gitmoot = p.Gitmoot
	out.Jev.RedactSegments = append([]string(nil), p.Jev.RedactSegments...)
	out.Collectors.SystemdDirs = append([]string(nil), p.Collectors.SystemdDirs...)
	out.Collectors.CronPaths = append([]string(nil), p.Collectors.CronPaths...)
	out.Collectors.PM2Dumps = append([]string(nil), p.Collectors.PM2Dumps...)
	out.Collectors.ConfigFiles = append([]string(nil), p.Collectors.ConfigFiles...)
	out.Collectors.StagehandDirs = append([]string(nil), p.Collectors.StagehandDirs...)
	if p.Collectors.Herdr != nil {
		herdr := *p.Collectors.Herdr
		herdr.SessionRoots = append([]string(nil), herdr.SessionRoots...)
		out.Collectors.Herdr = &herdr
	}
	out.CanonicalRoots = append([]CanonicalRoot(nil), p.CanonicalRoots...)
	out.Classification = p.Classification.clone()
	return out
}

// normalize expands "~" prefixes, fills the per-rule fields a cache entry may
// omit, and re-adds the built-in protections.
//
// It never replaces a value the document set explicitly: defaults are applied
// by decoding over DefaultPolicy, so "max_batch: 0" stays zero and fails
// validation instead of being silently corrected to the default.
func (p *Policy) normalize(paths Paths, defaults Policy) core.FieldErrors {
	var errs core.FieldErrors
	expandWith := func(expandPath func(p, home string) (string, error), field, value string) string {
		expanded, err := expandPath(value, paths.Home)
		if err != nil {
			errs.Add(field, "%s", err.Error())
			return value
		}
		return expanded
	}
	expand := func(field, value string) string { return expandWith(ExpandPath, field, value) }
	for i := range p.Roots {
		p.Roots[i].Path = expand(fmt.Sprintf("roots[%d].path", i), p.Roots[i].Path)
	}
	for i := range p.Prevention.Targets {
		p.Prevention.Targets[i].Path = expand(fmt.Sprintf("prevention.targets[%d].path", i), p.Prevention.Targets[i].Path)
	}
	if p.Prevention.LowDisk.Path != "" {
		p.Prevention.LowDisk.Path = expand("prevention.low_disk.path", p.Prevention.LowDisk.Path)
	}
	if len(p.Prevention.NotifyCommand) != 0 {
		p.Prevention.NotifyCommand[0] = expand("prevention.notify_command[0]", p.Prevention.NotifyCommand[0])
	}
	for i := range p.Protect.Paths {
		p.Protect.Paths[i] = expand(fmt.Sprintf("protect.paths[%d]", i), p.Protect.Paths[i])
	}
	for i := range p.Protect.NeverEnter {
		p.Protect.NeverEnter[i] = expand(fmt.Sprintf("protect.never_enter[%d]", i), p.Protect.NeverEnter[i])
	}
	for i := range p.Caches {
		p.Caches[i].Path = expand(fmt.Sprintf("caches[%d].path", i), p.Caches[i].Path)
		if p.Caches[i].OfficialBinary != "" {
			p.Caches[i].OfficialBinary = expand(fmt.Sprintf("caches[%d].official_binary", i), p.Caches[i].OfficialBinary)
		}
		if p.Caches[i].Action == "" {
			p.Caches[i].Action = core.ActionInvestigate
		}
		if p.Caches[i].Retention == "" {
			p.Caches[i].Retention = p.Retention.Default
		}
	}
	p.normalizeEvidenceExports(expand)
	p.normalizeWorkspaceArchives(expand)
	p.normalizeWorkspaceArchiveCategories(expand)
	p.normalizeStaleReport(expand)
	p.normalizeScratchCleanup(expand)
	p.normalizeOwners(expand)
	if p.Gitmoot.Home != "" {
		p.Gitmoot.Home = expand("gitmoot.home", p.Gitmoot.Home)
	}
	if p.Gitmoot.Database != "" {
		p.Gitmoot.Database = expand("gitmoot.database", p.Gitmoot.Database)
	}
	if p.Retention.QuarantineDir != "" {
		p.Retention.QuarantineDir = expand("retention.quarantine_dir", p.Retention.QuarantineDir)
	}
	for i := range p.Prevention.CacheTrims {
		if p.Prevention.CacheTrims[i].Path != "" {
			p.Prevention.CacheTrims[i].Path = expand(fmt.Sprintf("prevention.cache_trims[%d].path", i), p.Prevention.CacheTrims[i].Path)
		}
		if p.Prevention.CacheTrims[i].PathGlob != "" {
			p.Prevention.CacheTrims[i].PathGlob = expand(fmt.Sprintf("prevention.cache_trims[%d].path_glob", i), p.Prevention.CacheTrims[i].PathGlob)
		}
		if p.Prevention.CacheTrims[i].Kind == CacheTrimCargoTarget {
			// cargo-target runs no command, so it has no binary to expand.
			if p.Prevention.CacheTrims[i].MinIdle == 0 {
				p.Prevention.CacheTrims[i].MinIdle = Duration(DefaultCargoTargetIdle)
			}
			continue
		}
		p.Prevention.CacheTrims[i].Binary = expand(fmt.Sprintf("prevention.cache_trims[%d].binary", i), p.Prevention.CacheTrims[i].Binary)
	}
	if p.Collectors.ProcRoot != "" {
		p.Collectors.ProcRoot = expand("collectors.proc_root", p.Collectors.ProcRoot)
	}
	if herdr := p.Collectors.Herdr; herdr != nil {
		herdr.Binary = expand("collectors.herdr.binary", herdr.Binary)
		for i := range herdr.SessionRoots {
			herdr.SessionRoots[i] = expand(fmt.Sprintf("collectors.herdr.session_roots[%d]", i), herdr.SessionRoots[i])
		}
		herdr.ResolveRoots()
	}
	for i := range p.Collectors.SystemdDirs {
		p.Collectors.SystemdDirs[i] = expand(fmt.Sprintf("collectors.systemd_dirs[%d]", i), p.Collectors.SystemdDirs[i])
	}
	for i := range p.Collectors.CronPaths {
		p.Collectors.CronPaths[i] = expand(fmt.Sprintf("collectors.cron_paths[%d]", i), p.Collectors.CronPaths[i])
	}
	p.Collectors.StagehandStateDir = expand("collectors.stagehand_state_dir", p.Collectors.StagehandStateDir)
	if p.Collectors.DockerSocket != "" {
		// Docker is dialled at exactly this path: whitespace is part of it.
		p.Collectors.DockerSocket = expandWith(expandLiteralPath, "collectors.docker_socket", p.Collectors.DockerSocket)
	}
	for i := range p.Collectors.StagehandDirs {
		p.Collectors.StagehandDirs[i] = expand(fmt.Sprintf("collectors.stagehand_dirs[%d]", i), p.Collectors.StagehandDirs[i])
	}
	for i := range p.Collectors.ConfigFiles {
		p.Collectors.ConfigFiles[i] = expand(fmt.Sprintf("collectors.config_files[%d]", i), p.Collectors.ConfigFiles[i])
	}
	for i := range p.Collectors.PM2Dumps {
		p.Collectors.PM2Dumps[i] = expand(fmt.Sprintf("collectors.pm2_dumps[%d]", i), p.Collectors.PM2Dumps[i])
	}
	// Built-in protections are additive. A document that lists its own
	// protected paths must not silently drop the credential locations the
	// tool protects by default.
	p.Protect.Paths = mergeUnique(p.Protect.Paths, defaults.Protect.Paths)
	p.Protect.NamePatterns = mergeUnique(p.Protect.NamePatterns, defaults.Protect.NamePatterns)
	p.Protect.Paths = mergeUnique(p.Protect.Paths, p.Protect.NeverEnter)
	// Everything that compares protected paths compares them as spelled, so a
	// directory listed through a symlink is protected at its real path too.
	guard := noentry.New(p.Protect.NeverEnter)
	p.Protect.guard = &guard
	p.Protect.Paths = mergeUnique(p.Protect.Paths, guard.Paths())
	if paths.StateDir != "" && guard.Leads(paths.StateDir) {
		errs.Add("protect.never_enter", "holds the state directory %q, which every run writes to", paths.StateDir)
	}
	// A relocated quarantine directory is still a mutation boundary. The
	// default protections only cover the default location, so protect
	// whatever location the document actually configured.
	if p.Retention.QuarantineDir != "" {
		p.Protect.Paths = mergeUnique(p.Protect.Paths, []string{p.Retention.QuarantineDir})
	}
	if p.Gitmoot.Home != "" {
		p.Protect.Paths = mergeUnique(p.Protect.Paths, []string{p.Gitmoot.Home})
	}
	if p.Caches == nil {
		p.Caches = []CacheRule{}
	}
	if p.EvidenceExports == nil {
		p.EvidenceExports = []EvidenceExportRule{}
	}
	if p.Roots == nil {
		p.Roots = []Root{}
	}
	if p.Jev.RedactSegments == nil {
		p.Jev.RedactSegments = []string{}
	}
	if p.Collectors.SystemdDirs == nil {
		p.Collectors.SystemdDirs = []string{}
	}
	if p.Collectors.CronPaths == nil {
		p.Collectors.CronPaths = []string{}
	}
	if p.Collectors.ConfigFiles == nil {
		p.Collectors.ConfigFiles = []string{}
	}
	if p.Collectors.StagehandDirs == nil {
		p.Collectors.StagehandDirs = []string{}
	}
	if p.Collectors.PM2Dumps == nil {
		p.Collectors.PM2Dumps = []string{}
	}
	for i := range p.CanonicalRoots {
		p.CanonicalRoots[i].Path = expand(fmt.Sprintf("canonical_roots[%d].path", i), p.CanonicalRoots[i].Path)
	}
	if p.CanonicalRoots == nil {
		p.CanonicalRoots = []CanonicalRoot{}
	}
	p.Classification = p.Classification.normalized()
	return errs
}

// mergeUnique appends the values of extra that base does not already hold,
// preserving base order and then extra order.
func mergeUnique(base, extra []string) []string {
	seen := make(map[string]struct{}, len(base)+len(extra))
	out := make([]string, 0, len(base)+len(extra))
	for _, values := range [][]string{base, extra} {
		for _, v := range values {
			if _, dup := seen[v]; dup {
				continue
			}
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}
	return out
}

// Validate reports every field-level problem with the policy.
func (p *Policy) Validate() core.FieldErrors {
	var errs core.FieldErrors
	p.validateEvidenceExports(&errs)
	p.validateWorkspaceArchives(&errs)
	p.validateWorkspaceArchiveCategories(&errs)
	p.validateStaleReport(&errs)
	p.validateScratchCleanup(&errs)
	p.validateOwners(&errs)
	p.validateSourceNameApprovals(&errs)
	if p.Version != PolicyVersion {
		errs.Add("version", "must be %d, got %d", PolicyVersion, p.Version)
	}
	if len(p.Roots) == 0 {
		errs.Add("roots", "must declare at least one discovery root")
	}
	seenRoot := make(map[string]int, len(p.Roots))
	for i, root := range p.Roots {
		field := fmt.Sprintf("roots[%d]", i)
		if !core.IsCanonicalPath(root.Path) {
			errs.Add(field+".path", "must be an absolute path, got %q", root.Path)
		} else if first, dup := seenRoot[root.Path]; dup {
			errs.Add(field+".path", "duplicates roots[%d].path %q", first, root.Path)
		} else {
			seenRoot[root.Path] = i
		}
		if root.MaxDepth < 0 {
			errs.Add(field+".max_depth", "must not be negative, got %d", root.MaxDepth)
		}
		if root.ArchiveOnly && root.ReportOnly {
			errs.Add(field+".archive_only", "cannot be combined with report_only; archive_only is already report-only for every ordinary rule")
		}
		if root.MaxDepth > 64 {
			errs.Add(field+".max_depth", "must be at most 64, got %d", root.MaxDepth)
		}
	}
	for i, path := range p.Protect.Paths {
		if !core.IsCanonicalPath(path) {
			errs.Add(fmt.Sprintf("protect.paths[%d]", i), "must be an absolute path, got %q", path)
		}
	}
	for i, path := range p.Protect.NeverEnter {
		field := fmt.Sprintf("protect.never_enter[%d]", i)
		if !core.IsCanonicalPath(path) {
			errs.Add(field, "must be an absolute path, got %q", path)
			continue
		}
		for _, root := range p.Roots {
			if core.PathWithin(root.Path, path) {
				errs.Add(field, "contains the discovery root %q, which would list it", root.Path)
			}
		}
	}
	if p.Gitmoot.Database != "" && p.Protect.Guard().Leads(p.Gitmoot.Database) {
		errs.Add("gitmoot.database", "%q lies in a protect.never_enter directory, and every scan reads it", p.Gitmoot.Database)
	}
	if dir := p.Retention.QuarantineDir; dir != "" && p.Protect.Guard().Leads(dir) {
		errs.Add("retention.quarantine_dir", "%q lies in a protect.never_enter directory, and every cleanup writes to it", dir)
	}
	for i, pattern := range p.Protect.NamePatterns {
		if pattern == "" {
			errs.Add(fmt.Sprintf("protect.name_patterns[%d]", i), "must not be empty")
			continue
		}
		if _, err := filepath.Match(pattern, "probe"); err != nil {
			errs.Add(fmt.Sprintf("protect.name_patterns[%d]", i), "invalid pattern %q: %v", pattern, err)
		}
	}
	switch p.Protect.PublishedNameMatches {
	case "", PublishedNameMatchesRefuse, PublishedNameMatchesAllow:
	default:
		errs.Add("protect.published_name_matches", "must be %q or %q, got %q", PublishedNameMatchesRefuse, PublishedNameMatchesAllow, p.Protect.PublishedNameMatches)
	}
	if !p.Retention.Default.Valid() {
		errs.Add("retention.default", "unknown retention %q (allowed: %s)", string(p.Retention.Default), joinRetentions())
	}
	if p.Retention.Archived != "" && !p.Retention.Archived.Valid() {
		errs.Add("retention.archived", "unknown retention %q (allowed: %s)", string(p.Retention.Archived), joinRetentions())
	}
	if p.Retention.QuarantineDir != "" && !core.IsCanonicalPath(p.Retention.QuarantineDir) {
		errs.Add("retention.quarantine_dir", "must be an absolute path, got %q", p.Retention.QuarantineDir)
	}
	seenCache := make(map[string]int, len(p.Caches))
	for i, cache := range p.Caches {
		field := fmt.Sprintf("caches[%d]", i)
		if cache.Name == "" {
			errs.Add(field+".name", "must not be empty")
		} else if first, dup := seenCache[cache.Name]; dup {
			errs.Add(field+".name", "duplicates caches[%d].name %q", first, cache.Name)
		} else {
			seenCache[cache.Name] = i
		}
		if !core.IsCanonicalPath(cache.Path) {
			errs.Add(field+".path", "must be an absolute path, got %q", cache.Path)
		}
		if !cache.Action.Valid() {
			errs.Add(field+".action", "unknown action kind %q", string(cache.Action))
		} else if cache.Action == core.ActionRelocate {
			errs.Add(field+".action", "relocate is not a valid cache action")
		}
		if !cache.Retention.Valid() {
			errs.Add(field+".retention", "unknown retention %q (allowed: %s)", string(cache.Retention), joinRetentions())
		}
		if cache.Dedicated {
			if cache.Action != core.ActionDeleteCandidate {
				errs.Add(field+".action", "dedicated official prune requires delete_candidate")
			}
			if !core.IsCanonicalPath(cache.OfficialBinary) {
				errs.Add(field+".official_binary", "dedicated official prune requires an absolute executable path")
			}
		} else if cache.OfficialBinary != "" {
			errs.Add(field+".official_binary", "official binary requires dedicated: true")
		}
		if cache.Recovery != (CacheRecovery{}) {
			if !cache.Dedicated || strings.TrimSpace(cache.Recovery.Owner) == "" ||
				strings.TrimSpace(cache.Recovery.Approval) == "" || strings.TrimSpace(cache.Recovery.RebuildCost) == "" {
				errs.Add(field+".recovery", "requires a dedicated cache, owner, approval reference, and rebuild cost")
			}
			if cache.Recovery.MaxPruneBytes <= 0 || cache.Recovery.MinIdle.Duration() < time.Hour {
				errs.Add(field+".recovery", "requires positive max_prune_bytes and min_idle of at least 1h")
			}
		}
	}
	if p.Gitmoot.Home != "" && !core.IsCanonicalPath(p.Gitmoot.Home) {
		errs.Add("gitmoot.home", "must be an absolute path, got %q", p.Gitmoot.Home)
	}
	if p.Gitmoot.Database != "" && !core.IsCanonicalPath(p.Gitmoot.Database) {
		errs.Add("gitmoot.database", "must be an absolute path, got %q", p.Gitmoot.Database)
	}
	for i, cache := range p.Caches {
		if cache.MaxBytes < 0 {
			errs.Add(fmt.Sprintf("caches[%d].max_bytes", i), "must not be negative")
		}
		if cache.TTL.Duration() < 0 {
			errs.Add(fmt.Sprintf("caches[%d].ttl", i), "must not be negative")
		}
	}
	if p.Prevention.Recovery.Enabled {
		r := p.Prevention.Recovery
		if len(p.Prevention.Targets) == 0 || r.MaxStores < 1 || r.MaxStores > 16 || r.MaxBytes <= 0 ||
			r.Interval.Duration() < time.Hour || r.TimeBudget.Duration() <= 0 || r.TimeBudget.Duration() > time.Hour {
			errs.Add("prevention.recovery", "requires capacity targets, max_stores 1..16, positive max_bytes, interval >=1h, and time_budget in (0,1h]")
		}
		if !p.Collectors.Git || !p.Collectors.Processes || !p.Collectors.Services {
			errs.Add("prevention.recovery", "requires Git, process, and service collectors; active-use checks cannot be disabled")
		}
	}
	if p.Prevention.DeepInterval.Duration() <= 0 {
		errs.Add("prevention.deep_interval", "must be greater than zero")
	}
	if p.Prevention.MinFreeBytes < 0 {
		errs.Add("prevention.min_free_bytes", "must not be negative")
	}
	if p.Prevention.MinFreePercent < 0 || p.Prevention.MinFreePercent > 100 {
		errs.Add("prevention.min_free_percent", "must be between 0 and 100")
	}
	if p.Prevention.AlertInterval.Duration() <= 0 {
		errs.Add("prevention.alert_interval", "must be greater than zero")
	}
	if p.Prevention.CacheTrimInterval.Duration() < time.Minute || p.Prevention.CacheTrimInterval.Duration() > 2*time.Hour {
		errs.Add("prevention.cache_trim_interval", "must be between 1m and 2h")
	}
	if p.Prevention.History.KeepRecent < 1 || p.Prevention.History.KeepRecent > 1000 {
		errs.Add("prevention.history.keep_recent", "must be between 1 and 1000")
	}
	if p.Prevention.History.KeepDays < 0 || p.Prevention.History.KeepDays > 366 {
		errs.Add("prevention.history.keep_days", "must be between 0 and 366")
	}
	if p.Prevention.CapacityInterval.Duration() < time.Second || p.Prevention.CapacityInterval.Duration() > time.Hour {
		errs.Add("prevention.capacity_interval", "must be between 1s and 1h")
	}
	if len(p.Prevention.Targets) > 64 {
		errs.Add("prevention.targets", "at most 64 roots may have capacity targets")
	}
	if low := p.Prevention.LowDisk; low.Enabled() {
		if !core.IsCanonicalPath(low.Path) {
			errs.Add("prevention.low_disk.path", "must be an absolute clean path on the watched filesystem")
		}
		if low.MinFreeBytes <= 0 {
			errs.Add("prevention.low_disk.min_free_bytes", "must be positive")
		}
		if low.CheckInterval.Duration() < time.Second || low.CheckInterval.Duration() > time.Hour {
			errs.Add("prevention.low_disk.check_interval", "must be between 1s and 1h")
		}
		if low.MinInterval.Duration() < time.Minute || low.MinInterval.Duration() > 24*time.Hour {
			errs.Add("prevention.low_disk.min_interval", "must be between 1m and 24h")
		}
	} else if low.MinFreeBytes != 0 {
		errs.Add("prevention.low_disk.path", "is required with min_free_bytes")
	}
	if command := p.Prevention.NotifyCommand; len(command) != 0 {
		if !core.IsCanonicalPath(command[0]) {
			errs.Add("prevention.notify_command", "must start with an absolute executable path")
		}
		if len(p.Prevention.Targets) == 0 {
			errs.Add("prevention.notify_command", "requires prevention.targets: their capacity sample is what it checks")
		}
		if p.Prevention.NotifyBelowBytes <= 0 {
			errs.Add("prevention.notify_below_bytes", "must be positive with notify_command")
		}
		if timeout := p.Prevention.NotifyTimeout.Duration(); timeout < time.Second || timeout > 5*time.Minute {
			errs.Add("prevention.notify_timeout", "must be between 1s and 5m")
		}
		if p.Prevention.NotifyCooldown.Duration() < time.Minute || p.Prevention.NotifyCooldown.Duration() > 7*24*time.Hour {
			errs.Add("prevention.notify_cooldown", "must be between 1m and 168h")
		}
	}
	if p.Prevention.NotifyBelowBytes != 0 && len(p.Prevention.NotifyCommand) == 0 {
		errs.Add("prevention.notify_below_bytes", "requires notify_command")
	}
	trimKinds := map[string]bool{}
	for i, trim := range p.Prevention.CacheTrims {
		field := fmt.Sprintf("prevention.cache_trims[%d]", i)
		targets := []string{trim.TrimTarget()}
		switch trim.Kind {
		case CacheTrimGoBuild:
			if !core.IsCanonicalPath(trim.Path) || trim.Path == "/" {
				errs.Add(field+".path", "go-build requires the absolute cache directory")
			}
		case CacheTrimGoMod, CacheTrimPnpmStore:
			if !core.IsCanonicalPath(trim.Path) || trim.Path == "/" {
				errs.Add(field+".path", "%s requires the absolute cache directory", trim.Kind)
			} else if core.IsCanonicalPath(trim.Binary) && core.PathWithin(trim.Binary, trim.Path) {
				// The trim would delete the binary running it.
				errs.Add(field+".binary", "must not lie inside the cache it trims")
			}
		case CacheTrimDockerBuilder:
			if trim.Path != "" {
				errs.Add(field+".path", "docker-builder takes no path; Docker owns its build cache location")
			}
		case CacheTrimDockerImages:
			if trim.Path != "" {
				errs.Add(field+".path", "docker-images takes no path; Docker owns its image store")
			}
			targets = append(targets, ContainerdDataRoot)
		case CacheTrimCargoTarget:
			switch {
			case trim.PathGlob != "" && trim.Path != "":
				errs.Add(field+".path_glob", "takes no path; name one directory with path or several with path_glob")
			case trim.PathGlob != "":
				if reason := pathGlobProblem(trim.PathGlob); reason != "" {
					errs.Add(field+".path_glob", "%s", reason)
				}
				// Checked against archive_only roots below by GlobOverlaps.
				targets = nil
			case !core.IsCanonicalPath(trim.Path) || trim.Path == "/":
				errs.Add(field+".path", "cargo-target requires the absolute target directory or a path_glob")
			}
			if trim.Binary != "" {
				errs.Add(field+".binary", "cargo-target takes no binary; it runs no command")
			}
			if trim.MinIdle < 0 {
				errs.Add(field+".min_idle", "must not be negative")
			}
		default:
			errs.Add(field+".kind", "must be go-build, docker-builder, docker-images, go-mod, pnpm-store or cargo-target")
		}
		if trim.PathGlob != "" && trim.Kind != CacheTrimCargoTarget {
			errs.Add(field+".path_glob", "only cargo-target takes path_glob")
		}
		for _, root := range p.Roots {
			if root.ArchiveOnly && trim.Kind == CacheTrimCargoTarget && trim.PathGlob != "" && trim.GlobOverlaps(root.Path) {
				errs.Add(field+".path_glob", "overlaps archive_only root %q; only an archive category may remove data there", root.Path)
			}
		}
		for _, target := range targets {
			for _, root := range p.Roots {
				if root.ArchiveOnly && core.PathsOverlap(target, root.Path) {
					errs.Add(field+".path", "overlaps archive_only root %q; only an archive category may remove data there", root.Path)
				}
			}
		}
		for _, held := range p.Protect.NeverEnter {
			switch {
			case trim.PathGlob != "" && trim.Kind == CacheTrimCargoTarget:
				if trim.GlobOverlaps(held) {
					errs.Add(field+".path_glob", "matches or lies inside the protect.never_enter directory %q", held)
				}
			case slices.ContainsFunc(targets, func(target string) bool { return core.PathsOverlap(target, held) }):
				errs.Add(field+".path", "overlaps the protect.never_enter directory %q", held)
			}
		}
		key := trim.Kind + "\x00" + trim.Path + "\x00" + trim.PathGlob
		if trimKinds[key] {
			errs.Add(field, "duplicates an earlier cache trim")
		}
		trimKinds[key] = true
		if trim.Kind != CacheTrimCargoTarget {
			if !core.IsCanonicalPath(trim.Binary) {
				errs.Add(field+".binary", "must be an absolute executable path")
			}
			if trim.MinIdle != 0 {
				errs.Add(field+".min_idle", "only cargo-target takes min_idle")
			}
		}
		if trim.Kind == CacheTrimDockerImages {
			// max_bytes is optional: zero trims on every run.
			if trim.MaxBytes < 0 {
				errs.Add(field+".max_bytes", "must not be negative")
			}
			age := trim.MinAge.Duration()
			if age < MinDockerImageAge || age%time.Hour != 0 {
				errs.Add(field+".min_age", "docker-images requires a whole number of hours, at least %s", MinDockerImageAge)
			}
			if len(trim.Keep) > MaxDockerImageKeep {
				errs.Add(field+".keep", "at most %d patterns", MaxDockerImageKeep)
			}
			for j, pattern := range trim.Keep {
				if reason := dockerImagePatternProblem(pattern); reason != "" {
					errs.Add(fmt.Sprintf("%s.keep[%d]", field, j), "%s", reason)
				}
			}
			continue
		}
		if trim.MaxBytes <= 0 {
			errs.Add(field+".max_bytes", "must be positive")
		}
		if trim.MinAge != 0 {
			errs.Add(field+".min_age", "only docker-images takes min_age")
		}
		if len(trim.Keep) != 0 {
			errs.Add(field+".keep", "only docker-images takes keep")
		}
	}
	targetPaths := make(map[string]bool, len(p.Prevention.Targets))
	for i, target := range p.Prevention.Targets {
		field := fmt.Sprintf("prevention.targets[%d]", i)
		found := false
		for _, root := range p.Roots {
			found = found || target.Path == root.Path
		}
		if !found || targetPaths[target.Path] {
			errs.Add(field+".path", "must name a configured root exactly once")
		}
		targetPaths[target.Path] = true
		if target.TargetFreeBytes <= 0 || target.ReserveFreeBytes < 0 || target.ReserveFreeBytes > target.TargetFreeBytes {
			errs.Add(field, "target_free_bytes must be positive and reserve_free_bytes between zero and target")
		}
		if target.RecoveryMarginBytes < 0 || target.TargetFreeBytes > int64(^uint64(0)>>1)-target.RecoveryMarginBytes {
			errs.Add(field+".recovery_margin_bytes", "must be nonnegative and target plus margin must fit in int64")
		}
	}

	if p.Jev.Enabled && p.Jev.Model == "" {
		errs.Add("jev.model", "must be set when jev.enabled is true")
	}
	if p.Jev.MaxBatch <= 0 {
		errs.Add("jev.max_batch", "must be greater than zero, got %d", p.Jev.MaxBatch)
	}
	errs = append(errs, validateJev(p.Jev)...)
	for i, segment := range p.Jev.RedactSegments {
		if segment == "" {
			errs.Add(fmt.Sprintf("jev.redact_segments[%d]", i), "must not be empty")
		}
	}
	if p.Limits.GitTimeout.Duration() <= 0 {
		errs.Add("limits.git_timeout", "must be greater than zero, got %s", p.Limits.GitTimeout)
	}
	if p.Limits.CommandTimeout.Duration() <= 0 {
		errs.Add("limits.command_timeout", "must be greater than zero, got %s", p.Limits.CommandTimeout)
	}
	if d := p.Limits.ArchiveVerifyTimeout.Duration(); d <= 0 || d > 24*time.Hour {
		errs.Add("limits.archive_verify_timeout", "must be greater than zero and at most 24h, got %s", p.Limits.ArchiveVerifyTimeout)
	}
	for _, bound := range []struct {
		field string
		value int
	}{
		{"limits.max_entries", p.Limits.MaxEntries},
		{"limits.max_dir_entries", p.Limits.MaxDirEntries},
		{"limits.deep_size_max_entries", p.Limits.DeepSizeMaxEntries},
		{"limits.deep_size_max_depth", p.Limits.DeepSizeMaxDepth},
		{"limits.dependent_index_max_entries", p.Limits.DependentIndexMaxEntries},
	} {
		if bound.value <= 0 {
			errs.Add(bound.field, "must be greater than zero, got %d", bound.value)
		}
	}
	seenClass := make(map[core.ArtifactClass]int, len(p.CanonicalRoots))
	for i, root := range p.CanonicalRoots {
		field := fmt.Sprintf("canonical_roots[%d]", i)
		if !root.Class.Valid() {
			errs.Add(field+".class", "unknown artifact class %q", string(root.Class))
		} else if first, dup := seenClass[root.Class]; dup {
			errs.Add(field+".class", "duplicates canonical_roots[%d].class %q", first, string(root.Class))
		} else {
			seenClass[root.Class] = i
		}
		if !core.IsCanonicalPath(root.Path) {
			errs.Add(field+".path", "must be an absolute path, got %q", root.Path)
		}
	}
	for i, marker := range p.Classification.ProjectMarkers {
		field := fmt.Sprintf("classification.project_markers[%d]", i)
		switch {
		case marker == "":
			errs.Add(field, "must not be empty")
		case strings.ContainsAny(marker, "*?["):
			errs.Add(field, "must be a literal file name, got the pattern %q: "+
				"markers are detected with a single lstat, so a glob would never match", marker)
		case marker == "." || marker == ".." || marker == "/":
			// These resolve to the directory itself, its parent, or the
			// filesystem root, so one such entry would mark every scanned
			// directory as a project.
			errs.Add(field, "must be a plain file name inside the directory, got %q, which would match every directory", marker)
		case !validMarkerName(marker):
			// A nested path does not match everything; it simply is not a
			// marker. Markers are detected with one lstat of a name inside
			// the directory.
			errs.Add(field, "must be a plain file name inside the directory, got %q", marker)
		}
	}
	for _, group := range []struct {
		field    string
		patterns []string
	}{
		{"classification.worktree_markers", p.Classification.WorktreeMarkers},
		{"classification.generated_names", p.Classification.GeneratedNames},
		{"classification.cache_names", p.Classification.CacheNames},
		{"classification.backup_names", p.Classification.BackupNames},
		{"classification.operational_names", p.Classification.OperationalNames},
		{"classification.evidence_names", p.Classification.EvidenceNames},
	} {
		for i, pattern := range group.patterns {
			if pattern == "" {
				errs.Add(fmt.Sprintf("%s[%d]", group.field, i), "must not be empty")
				continue
			}
			if _, err := filepath.Match(pattern, "probe"); err != nil {
				errs.Add(fmt.Sprintf("%s[%d]", group.field, i), "invalid pattern %q: %v", pattern, err)
			}
		}
	}
	if p.Safety.MinFreeBytes < 0 {
		errs.Add("safety.min_free_bytes", "must not be negative, got %d", p.Safety.MinFreeBytes)
	}
	if p.Collectors.Processes && !core.IsCanonicalPath(p.Collectors.ProcRoot) {
		errs.Add("collectors.proc_root", "must be an absolute path while collectors.processes is true, got %q", p.Collectors.ProcRoot)
	}
	for _, group := range []struct {
		field  string
		values []string
	}{
		{"collectors.systemd_dirs", p.Collectors.SystemdDirs},
		{"collectors.cron_paths", p.Collectors.CronPaths},
		{"collectors.pm2_dumps", p.Collectors.PM2Dumps},
		{"collectors.config_files", p.Collectors.ConfigFiles},
		{"collectors.stagehand_dirs", p.Collectors.StagehandDirs},
	} {
		for i, value := range group.values {
			if !core.IsCanonicalPath(value) {
				errs.Add(fmt.Sprintf("%s[%d]", group.field, i), "must be an absolute path, got %q", value)
			}
		}
	}
	if dir := p.Collectors.StagehandStateDir; dir != "" && !core.IsCanonicalPath(dir) {
		errs.Add("collectors.stagehand_state_dir", "must be an absolute path, got %q", dir)
	}
	if socket := p.Collectors.DockerSocket; socket != "" && !core.IsCanonicalPath(socket) {
		errs.Add("collectors.docker_socket", "must be an absolute path or empty, got %q", socket)
	}
	if herdr := p.Collectors.Herdr; herdr != nil {
		if !core.IsCanonicalPath(herdr.Binary) {
			errs.Add("collectors.herdr.binary", "must be an absolute executable path, got %q", herdr.Binary)
		}
		if len(herdr.SessionRoots) == 0 {
			errs.Add("collectors.herdr.session_roots", "must name at least one OMP session store")
		}
		stores := herdr.Stores()
		for i, root := range herdr.SessionRoots {
			field := fmt.Sprintf("collectors.herdr.session_roots[%d]", i)
			switch {
			case !CategoryOMPSessions.StateRootShape(root):
				errs.Add(field, "must be an absolute OMP session store such as /root/.omp/agent/sessions, got %q", root)
			case slices.ContainsFunc(stores[:i], func(store string) bool { return core.PathsOverlap(store, stores[i]) }):
				errs.Add(field, "names the same store as an earlier root (or one inside it), possibly through a symlink: %q", root)
			}
		}
	}
	return errs
}

func joinRetentions() string {
	values := core.Retentions()
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = string(v)
	}
	return strings.Join(out, ", ")
}

// validMarkerName reports whether a project marker names a single file
// inside a directory.
//
// Rejected: "", "." and ".." (always resolve), anything containing a path
// separator, and anything filepath.Base does not return unchanged. Callers
// distinguish the always-matching values from merely nested ones so the
// diagnostic does not overclaim.
func validMarkerName(marker string) bool {
	switch marker {
	case "", ".", "..":
		return false
	}
	if strings.ContainsRune(marker, '/') || strings.ContainsRune(marker, filepath.Separator) {
		return false
	}
	return filepath.Base(marker) == marker
}

// clone deep-copies every pattern list.
func (c Classification) clone() Classification {
	out := c
	for _, pair := range []struct {
		src *[]string
		dst *[]string
	}{
		{&c.ProjectMarkers, &out.ProjectMarkers},
		{&c.WorktreeMarkers, &out.WorktreeMarkers},
		{&c.GeneratedNames, &out.GeneratedNames},
		{&c.CacheNames, &out.CacheNames},
		{&c.BackupNames, &out.BackupNames},
		{&c.OperationalNames, &out.OperationalNames},
		{&c.EvidenceNames, &out.EvidenceNames},
	} {
		*pair.dst = append([]string(nil), *pair.src...)
	}
	return out
}

// normalized replaces nil lists with empty ones so the effective policy
// renders identically however it was written.
func (c Classification) normalized() Classification {
	out := c
	for _, list := range []*[]string{
		&out.ProjectMarkers, &out.WorktreeMarkers, &out.GeneratedNames,
		&out.CacheNames, &out.BackupNames, &out.OperationalNames, &out.EvidenceNames,
	} {
		if *list == nil {
			*list = []string{}
		}
	}
	return out
}

// validateJev checks the provider settings. They are validated whether or
// not the provider is enabled, so turning it on later cannot expose a
// configuration nobody checked.
func validateJev(j JevPolicy) core.FieldErrors {
	var errs core.FieldErrors
	if err := validateEndpoint(j.Endpoint); err != nil {
		errs.Add("jev.endpoint", "%v", err)
	}
	if j.Model != "~typesafe/jev-latest" {
		errs.Add("jev.model", "must use the OpenRouter rolling alias ~typesafe/jev-latest, got %q", j.Model)
	}
	if !isEnvName(j.APIKeyEnv) {
		errs.Add("jev.api_key_env", "must name an environment variable, got %q", j.APIKeyEnv)
	}
	if j.MaxStateTokens <= 0 || j.MaxStateTokens > 28000 {
		errs.Add("jev.max_state_tokens", "must be within (0, 28000], the bounded request budget; got %d", j.MaxStateTokens)
	}
	if j.Timeout.Duration() <= 0 {
		errs.Add("jev.timeout", "must be greater than zero, got %s", j.Timeout)
	}
	if j.MaxRetries < 0 || j.MaxRetries > 5 {
		errs.Add("jev.max_retries", "must be within [0, 5], got %d", j.MaxRetries)
	}
	if j.MinInterval.Duration() < 0 {
		errs.Add("jev.min_interval", "must not be negative, got %s", j.MinInterval)
	}
	if j.BreakerFailures <= 0 {
		errs.Add("jev.breaker_failures", "must be greater than zero, got %d", j.BreakerFailures)
	}
	if j.MinConfidence < 0 || j.MinConfidence > 1 {
		errs.Add("jev.min_confidence", "must be within [0, 1], got %v", j.MinConfidence)
	}
	if j.MaxUnsafe < 0 || j.MaxUnsafe > 1 {
		errs.Add("jev.max_unsafe", "must be within [0, 1], got %v", j.MaxUnsafe)
	}
	if j.PricePerMTokUSD < 0 {
		errs.Add("jev.price_per_mtok_usd", "must not be negative, got %v", j.PricePerMTokUSD)
	}
	if j.CacheTTL.Duration() <= 0 {
		errs.Add("jev.cache_ttl", "must be greater than zero, got %s", j.CacheTTL)
	}
	return errs
}

// validateEndpoint only accepts OpenRouter's System One endpoint in
// production. Loopback HTTP remains available for isolated fake-server
// tests; stale direct-provider URLs must fail before any request is made.
func validateEndpoint(raw string) error {
	if raw == openRouterSystemOneEndpoint {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return fmt.Errorf("must be the OpenRouter System One endpoint or loopback HTTP")
	}
	if u.Scheme == "http" {
		host := u.Hostname()
		if host == "localhost" {
			return nil
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return nil
		}
	}
	return fmt.Errorf("must be the OpenRouter System One endpoint or loopback HTTP")
}

// isEnvName reports whether s is a valid environment variable name.
func isEnvName(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r == '_':
		case r >= '0' && r <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}
