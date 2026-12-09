package core

import (
	"fmt"
	"strings"
	"time"
)

// EntryKind is the filesystem shape of a discovered entry.
type EntryKind string

const (
	EntryKindDirectory EntryKind = "directory"
	EntryKindFile      EntryKind = "file"
	EntryKindSymlink   EntryKind = "symlink"
	EntryKindSpecial   EntryKind = "special"
	EntryKindUnknown   EntryKind = "unknown"
)

var entryKinds = []EntryKind{EntryKindDirectory, EntryKindFile, EntryKindSymlink, EntryKindSpecial, EntryKindUnknown}

// Valid reports whether k is a known entry kind.
func (k EntryKind) Valid() bool { return validEnum(k, entryKinds) }

// ArtifactClass is what an entry appears to be. It is a description, never an
// authorization: classification alone never permits a mutation.
type ArtifactClass string

const (
	ClassPrimaryProject    ArtifactClass = "primary_project"
	ClassTaskWorktree      ArtifactClass = "task_worktree"
	ClassGeneratedArtifact ArtifactClass = "generated_artifact"
	ClassCache             ArtifactClass = "cache"
	ClassBackup            ArtifactClass = "backup"
	ClassOperationalTool   ArtifactClass = "operational_tool"
	ClassEvidence          ArtifactClass = "durable_evidence"
	ClassUnknown           ArtifactClass = "unknown"
)

var artifactClasses = []ArtifactClass{
	ClassPrimaryProject, ClassTaskWorktree, ClassGeneratedArtifact, ClassCache,
	ClassBackup, ClassOperationalTool, ClassEvidence, ClassUnknown,
}

// Valid reports whether c is a known artifact class.
func (c ArtifactClass) Valid() bool { return validEnum(c, artifactClasses) }

// ParseArtifactClass converts s into an ArtifactClass. Stored classes are
// parsed rather than cast so a corrupt row fails instead of decoding to a
// class the planner never produced.
func ParseArtifactClass(s string) (ArtifactClass, error) {
	return parseEnum(s, artifactClasses, "artifact class")
}

// EvidenceSource names the collector that produced an observation.
type EvidenceSource string

const (
	SourceFilesystem EvidenceSource = "filesystem"
	SourceGit        EvidenceSource = "git"
	SourceProcess    EvidenceSource = "process"
	SourceService    EvidenceSource = "service"
	SourceScheduler  EvidenceSource = "scheduler"
	SourceJob        EvidenceSource = "job"
	SourceCacheTool  EvidenceSource = "cache_tool"
	SourcePolicy     EvidenceSource = "policy"
	SourceModel      EvidenceSource = "model"
	SourceOperator   EvidenceSource = "operator"
)

var evidenceSources = []EvidenceSource{
	SourceFilesystem, SourceGit, SourceProcess, SourceService, SourceScheduler,
	SourceJob, SourceCacheTool, SourcePolicy, SourceModel, SourceOperator,
}

// Valid reports whether s is a known evidence source.
func (s EvidenceSource) Valid() bool { return validEnum(s, evidenceSources) }

// ProtectionKind enumerates the deterministic guards of the safety contract.
// A protection is never overridable by a model answer.
type ProtectionKind string

const (
	ProtectActiveProcess   ProtectionKind = "active_process"
	ProtectRegisteredAgent ProtectionKind = "registered_agent"
	// ProtectLiveAgentSession marks an OMP session (its transcript and
	// session folder) that a live herdr agent resumes: never archived,
	// quarantined or expired (owner, 2026-11-18).
	ProtectLiveAgentSession   ProtectionKind = "live_agent_session"
	ProtectOwningJob          ProtectionKind = "owning_job"
	ProtectDirtyRepository    ProtectionKind = "dirty_repository"
	ProtectStashedWork        ProtectionKind = "stashed_work"
	ProtectUnpublishedCommits ProtectionKind = "unpublished_commits"
	ProtectBrokenGitMetadata  ProtectionKind = "broken_git_metadata"
	ProtectLockHeld           ProtectionKind = "lock_held"
	ProtectServiceReference   ProtectionKind = "service_reference"
	ProtectSensitiveContent   ProtectionKind = "sensitive_content"
	ProtectLiveDatabase       ProtectionKind = "live_database"
	ProtectDurableEvidence    ProtectionKind = "durable_evidence"
	ProtectSymlinkEscape      ProtectionKind = "symlink_escape"
	ProtectIdentityChanged    ProtectionKind = "identity_changed"
	ProtectInsufficientSpace  ProtectionKind = "insufficient_space"
	ProtectCrossFilesystem    ProtectionKind = "cross_filesystem"
	ProtectCollectorFailure   ProtectionKind = "collector_failure"
	ProtectPolicyProtected    ProtectionKind = "policy_protected"
	// ProtectArchiveOnlyRoot marks an entry of an archive_only root: no
	// ordinary cleanup may act on it; only an owner-approved archive category
	// may, and only once its verified archive exactly binds the entry.
	ProtectArchiveOnlyRoot ProtectionKind = "archive_only_root"
)

var protectionKinds = []ProtectionKind{
	ProtectActiveProcess, ProtectRegisteredAgent, ProtectLiveAgentSession, ProtectOwningJob, ProtectDirtyRepository,
	ProtectStashedWork, ProtectUnpublishedCommits, ProtectBrokenGitMetadata, ProtectLockHeld,
	ProtectServiceReference, ProtectSensitiveContent, ProtectLiveDatabase, ProtectDurableEvidence,
	ProtectSymlinkEscape, ProtectIdentityChanged, ProtectInsufficientSpace, ProtectCrossFilesystem,
	ProtectCollectorFailure, ProtectPolicyProtected, ProtectArchiveOnlyRoot,
}

// ProtectionKinds returns every protection kind in the contract. The safety
// engine uses it to prove that each kind has remediation text, so a new
// protection cannot ship as a refusal with no way out.
func ProtectionKinds() []ProtectionKind { return copyEnum(protectionKinds) }

// Valid reports whether k is a known protection kind.
func (k ProtectionKind) Valid() bool { return validEnum(k, protectionKinds) }

// FilesystemID is the stable identity of a path. It is revalidated before any
// mutation: a changed device or inode means the target is not what was planned.
type FilesystemID struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}

// String renders the identity as "device:inode".
func (f FilesystemID) String() string { return fmt.Sprintf("%d:%d", f.Device, f.Inode) }

// Zero reports whether the identity is unset.
func (f FilesystemID) Zero() bool { return f.Device == 0 && f.Inode == 0 }

// Ownership records the POSIX owner and mode of an entry.
type Ownership struct {
	UID  uint32 `json:"uid"`
	GID  uint32 `json:"gid"`
	Mode string `json:"mode"`
}

// GitState is the Git view of an entry. A nil GitState means "not a Git
// working tree"; a non-nil value with Degraded set means the collector could
// not finish and the entry must be treated as unknown, never as clean.
type GitState struct {
	RepoRoot      string `json:"repo_root"`
	WorktreeOf    string `json:"worktree_of,omitempty"`
	Bare          bool   `json:"bare"`
	Remote        string `json:"remote,omitempty"`
	Branch        string `json:"branch,omitempty"`
	Head          string `json:"head,omitempty"`
	UpstreamKnown bool   `json:"upstream_known"`
	// LastActivity is the newest modification of the checkout directory or
	// its Git HEAD, index, or HEAD reflog: when anyone last checked out,
	// staged, committed, or created a top-level file. Zero means unknown.
	LastActivity time.Time `json:"last_activity,omitempty"`
	// PublicationKnown records that UnpublishedCommits was measured against
	// every remote-tracking branch. Without it publication is unknown.
	PublicationKnown bool `json:"publication_known"`
	// ContentsKnown means a bounded proof found no unapproved descendants.
	// Only explicitly reviewed source-name exceptions require content hashing.
	// Omit new zero fields to preserve legacy receipt JSON identity checks.
	ContentsKnown bool `json:"contents_known,omitempty"`
	// ContentsProtection is an observed policy refusal, not broken Git metadata.
	ContentsProtection string `json:"contents_protection,omitempty"`
	// PublishedSecrets are built-in secret names the contents proof found
	// tracked, unmodified, at the published HEAD
	// (protect.published_name_matches: allow). Each still refuses.
	PublishedSecrets []PublishedSecret `json:"published_secrets,omitempty"`
	// SourceApprovalFingerprint binds any used source exception to its complete
	// current approval policy. Changes invalidate quarantine/expiry snapshots.
	SourceApprovalFingerprint string `json:"source_approval_fingerprint,omitempty"`
	DirtyFiles                int    `json:"dirty_files"`
	// Stashes counts stash entries removing this checkout would lose. A
	// linked worktree shares its repository's stashes, so it records zero.
	Stashes            int    `json:"stashes"`
	UnpublishedCommits int    `json:"unpublished_commits"`
	Locked             bool   `json:"locked"`
	Degraded           bool   `json:"degraded"`
	DegradedReason     string `json:"degraded_reason,omitempty"`
}

// Clean reports whether the working tree holds no unpublished local work.
// A degraded collection is never clean.
func (g *GitState) Clean() bool {
	if g == nil {
		return false
	}
	return !g.Degraded && g.DirtyFiles == 0 && g.Stashes == 0 && g.UnpublishedCommits == 0 && !g.Locked &&
		(g.Bare || g.PublicationKnown)
}

// Evidence is one observation about an entry, attributed to its collector.
type Evidence struct {
	Source     EvidenceSource `json:"source"`
	Signal     string         `json:"signal"`
	Detail     string         `json:"detail,omitempty"`
	ObservedAt time.Time      `json:"observed_at"`
}

// UnknownSignalPrefix starts the signal of evidence a collector could not
// observe.
const UnknownSignalPrefix = "unknown:"

// Unknown reports whether e records something a collector could not
// observe; unknown state is never absence of risk.
func (e Evidence) Unknown() bool { return strings.HasPrefix(e.Signal, UnknownSignalPrefix) }

// Validate checks a single evidence record.
func (e Evidence) Validate(field string) FieldErrors {
	var errs FieldErrors
	if !e.Source.Valid() {
		errs.Add(field+".source", "unknown evidence source %q", string(e.Source))
	}
	if strings.TrimSpace(e.Signal) == "" {
		errs.Add(field+".signal", "must not be empty")
	}
	if e.ObservedAt.IsZero() {
		errs.Add(field+".observed_at", "must be set")
	}
	return errs
}

// Protection is a deterministic reason an entry may not be mutated.
type Protection struct {
	Kind   ProtectionKind `json:"kind"`
	Reason string         `json:"reason"`
	Source EvidenceSource `json:"source"`
	// Remediation tells the operator what would clear this protection. A
	// refusal without it is a dead end, so the safety engine fills it for
	// every protection it reports.
	Remediation string `json:"remediation,omitempty"`
	Blocking    bool   `json:"blocking"`
}

// Validate checks a single protection record.
func (p Protection) Validate(field string) FieldErrors {
	var errs FieldErrors
	if !p.Kind.Valid() {
		errs.Add(field+".kind", "unknown protection kind %q", string(p.Kind))
	}
	if !p.Source.Valid() {
		errs.Add(field+".source", "unknown evidence source %q", string(p.Source))
	}
	if strings.TrimSpace(p.Reason) == "" {
		errs.Add(field+".reason", "must not be empty")
	}
	return errs
}

// Entry is one discovered path together with everything known about it.
type Entry struct {
	ContractVersion int          `json:"contract_version"`
	Path            string       `json:"path"`
	Root            string       `json:"root"`
	Kind            EntryKind    `json:"kind"`
	FilesystemID    FilesystemID `json:"filesystem_id"`
	Ownership       Ownership    `json:"ownership"`
	SizeBytes       int64        `json:"size_bytes"`
	// SizeIsLowerBound means a deep size stopped at a budget: the entry is
	// at least SizeBytes, possibly much larger.
	SizeIsLowerBound bool      `json:"size_is_lower_bound,omitempty"`
	SizeIsDeep       bool      `json:"size_is_deep"`
	ModifiedAt       time.Time `json:"modified_at"`
	// LatestModifiedAt is set only by a complete deep walk. A cache TTL
	// cannot infer subtree age from the directory inode's mtime alone.
	LatestModifiedAt time.Time                `json:"latest_modified_at,omitempty"`
	AccessedAt       time.Time                `json:"accessed_at"`
	SymlinkTarget    string                   `json:"symlink_target,omitempty"`
	CanonicalPath    string                   `json:"canonical_path,omitempty"`
	Destination      string                   `json:"destination,omitempty"`
	Fingerprint      string                   `json:"fingerprint,omitempty"`
	Class            ArtifactClass            `json:"class"`
	Git              *GitState                `json:"git,omitempty"`
	ExportArchive    *ExportArchiveBinding    `json:"export_archive,omitempty"`
	WorkspaceArchive *WorkspaceArchiveBinding `json:"workspace_archive,omitempty"`
	Evidence         []Evidence               `json:"evidence,omitempty"`
	Protections      []Protection             `json:"protections,omitempty"`
	Recommendation   *Recommendation          `json:"recommendation,omitempty"`
	ObservedAt       time.Time                `json:"observed_at"`
}

// Protected reports whether any blocking protection applies. Callers must
// treat a protected entry as immutable regardless of any recommendation.
func (e *Entry) Protected() bool {
	for _, p := range e.Protections {
		if p.Blocking {
			return true
		}
	}
	return false
}

// Normalize fills the contract version and forces every timestamp to UTC so
// stored and emitted documents are byte-stable across machines.
func (e *Entry) Normalize() {
	if e.ContractVersion == 0 {
		e.ContractVersion = ContractVersion
	}
	if e.Class == "" {
		e.Class = ClassUnknown
	}
	if e.Kind == "" {
		e.Kind = EntryKindUnknown
	}
	e.ModifiedAt = e.ModifiedAt.UTC()
	if !e.LatestModifiedAt.IsZero() {
		e.LatestModifiedAt = e.LatestModifiedAt.UTC()
	}
	e.AccessedAt = e.AccessedAt.UTC()
	e.ObservedAt = e.ObservedAt.UTC()
	for i := range e.Evidence {
		e.Evidence[i].ObservedAt = e.Evidence[i].ObservedAt.UTC()
	}
	if e.WorkspaceArchive != nil {
		e.WorkspaceArchive.CreatedAt = e.WorkspaceArchive.CreatedAt.UTC()
	}
	if e.Recommendation != nil {
		e.Recommendation.DecidedAt = e.Recommendation.DecidedAt.UTC()
	}
}

// Validate reports every field-level problem with the entry.
func (e *Entry) Validate() error {
	var errs FieldErrors
	if e.ContractVersion != ContractVersion {
		errs.Add("contract_version", "must be %d, got %d", ContractVersion, e.ContractVersion)
	}
	if !isAbsClean(e.Path) {
		errs.Add("path", "must be an absolute, cleaned path, got %q", e.Path)
	}
	if !isAbsClean(e.Root) {
		errs.Add("root", "must be an absolute, cleaned path, got %q", e.Root)
	}
	if !e.Kind.Valid() {
		errs.Add("kind", "unknown entry kind %q", string(e.Kind))
	}
	if !e.Class.Valid() {
		errs.Add("class", "unknown artifact class %q", string(e.Class))
	}
	if e.SizeBytes < 0 {
		errs.Add("size_bytes", "must not be negative, got %d", e.SizeBytes)
	}
	if e.ObservedAt.IsZero() {
		errs.Add("observed_at", "must be set")
	}
	for i, ev := range e.Evidence {
		errs = append(errs, ev.Validate(fmt.Sprintf("evidence[%d]", i))...)
	}
	for i, p := range e.Protections {
		errs = append(errs, p.Validate(fmt.Sprintf("protections[%d]", i))...)
	}
	if e.Recommendation != nil {
		errs = append(errs, e.Recommendation.Validate("recommendation")...)
	}
	return errs.ErrorOrNil()
}
