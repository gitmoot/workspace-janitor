// Package workspacearchive stores copy-only, verified tar archives of released
// directories and files. It never deletes the source or an archive; local
// removal stays with the existing quarantine and expiry engine.
package workspacearchive

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/gitmoot/workspace-janitor/internal/config"
	"github.com/gitmoot/workspace-janitor/internal/core"
	"github.com/gitmoot/workspace-janitor/internal/noentry"
)

// ManifestVersion is the only manifest layout Check accepts.
const ManifestVersion = 1

// Member types recorded in a manifest. Other file types are refused.
const (
	TypeDirectory = "dir"
	TypeFile      = "file"
	TypeSymlink   = "symlink"
)

// Member is one archived tree entry. Path is relative to the archived
// directory; the archived directory or file itself is ".". A companion's Path
// is its base name.
type Member struct {
	Path       string `json:"path"`
	Type       string `json:"type"`
	Size       int64  `json:"size"`
	Mode       uint32 `json:"mode"`
	UID        uint32 `json:"uid"`
	GID        uint32 `json:"gid"`
	ModifiedNS int64  `json:"mtime_ns"`
	Linkname   string `json:"linkname,omitempty"`
	SHA256     string `json:"sha256,omitempty"`
}

// Bundle records the verified Git history of a linked worktree, whose tree
// holds only a pointer to history kept elsewhere.
type Bundle struct {
	File          string `json:"file"`
	Bytes         int64  `json:"bytes"`
	SHA256        string `json:"sha256"`
	Head          string `json:"head"`
	WorktreeAdmin string `json:"worktree_admin"`
	AdminLocked   bool   `json:"admin_locked"`
}

// Manifest is the durable receipt of one verified archive. ContentBytes
// includes the companion; Companion is the archived companion sibling
// (rule.Companion), nil when the rule has none or it was absent, which
// binding then requires.
type Manifest struct {
	Version          int                         `json:"version"`
	Name             string                      `json:"name"`
	SourcePath       string                      `json:"source_path"`
	Source           core.FilesystemID           `json:"source"`
	RuleSHA256       string                      `json:"rule_sha256"`
	Rule             config.WorkspaceArchiveRule `json:"rule"`
	ArchiveDirectory core.FilesystemID           `json:"archive_directory"`
	MountSource      string                      `json:"mount_source"`
	FSType           string                      `json:"fstype"`
	TarFile          string                      `json:"tar_file"`
	TarBytes         int64                       `json:"tar_bytes"`
	StreamSHA256     string                      `json:"stream_sha256"`
	ReadbackSHA256   string                      `json:"readback_sha256"`
	ContentBytes     int64                       `json:"content_bytes"`
	Members          []Member                    `json:"members"`
	Companion        *Member                     `json:"companion,omitempty"`
	Bundle           *Bundle                     `json:"bundle,omitempty"`
	CreatedAt        time.Time                   `json:"created_at"`
	VerifiedAt       time.Time                   `json:"verified_at"`
}

// Binding is what an operator pins as archive.manifest/manifest_sha256.
type Binding struct {
	Manifest       string `json:"manifest"`
	ManifestSHA256 string `json:"manifest_sha256"`
}

// Scope supplies the host observations Create and Inspect need. Every
// location is explicit so tests can point at isolated fixtures.
type Scope struct {
	// ProcRoot is procfs ("/proc" in production).
	ProcRoot string
	// SearchRoots are walked for external dependents of the source.
	SearchRoots []string
	// SensitiveNames are additional base-name patterns (filepath.Match)
	// that keep an item local, normally policy protect.name_patterns.
	SensitiveNames []string
	// PublishedNameMatches lets a secret-like file that the tree's own
	// repository tracks unmodified at a published HEAD pass the screen
	// (policy protect.published_name_matches: allow).
	PublishedNameMatches bool
	// MaxEntries bounds the archived tree and each dependent walk; an
	// exceeded bound refuses rather than archiving a partial view.
	MaxEntries int
	// Dependents, when set, replaces the per-tree walk of SearchRoots with a
	// snapshot index built once (BuildDependentIndex) and shared by many
	// trees. Pointers created after the snapshot are not seen.
	Dependents *DependentIndex
	// NoEntry holds the directories nothing here may open (policy
	// protect.never_enter). A unit that is, contains or keeps its Git history
	// in one is refused. The dependent search leaves them out: a link inside
	// one that points at the unit is not seen.
	NoEntry noentry.Guard
}

// closed refuses a unit that could not be read without opening a directory
// NoEntry holds.
func (s Scope) closed(paths ...string) error {
	for _, path := range paths {
		if s.NoEntry.Overlaps(path) || s.NoEntry.Leads(path) || s.NoEntry.LeadsGit(path) {
			return fmt.Errorf("%s cannot be read whole: %s", path, noentry.Reason)
		}
	}
	return nil
}

// Inspection is the refusal-free result of the pre-archive checks. Members
// and ContentBytes include an archived companion.
type Inspection struct {
	Source         core.FilesystemID `json:"source"`
	Members        int               `json:"members"`
	ContentBytes   int64             `json:"content_bytes"`
	LinkedWorktree bool              `json:"linked_worktree"`
	MountSource    string            `json:"mount_source"`
	FSType         string            `json:"fstype"`
	// PublishedNameMatches lists secret-like names that passed the screen
	// as published tracked files.
	PublishedNameMatches []string `json:"published_name_matches,omitempty"`
	// PublishedSecrets lists built-in secret names found tracked,
	// unmodified, at a published HEAD: leaks to rotate and remove from Git.
	// They refuse the archive; Inspect returns them with that refusal.
	PublishedSecrets []core.PublishedSecret `json:"published_secrets,omitempty"`
}

// File names inside the archive directory; Create never replaces them.
func TarName(rule config.WorkspaceArchiveRule) string    { return rule.Name + ".tar" }
func BundleName(rule config.WorkspaceArchiveRule) string { return rule.Name + ".bundle" }
func ManifestName(rule config.WorkspaceArchiveRule) string {
	return rule.Name + ".manifest.json"
}

// RuleHash binds name, path, companion, owner, release and destination. The
// pinned receipt, dependent scan scope, live mount expectations, live
// mentions and local expiry settings are excluded: they are checked afresh
// and changing them does not change the archive.
func RuleHash(rule config.WorkspaceArchiveRule) string {
	data, _ := json.Marshal(archiveRule(rule))
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func archiveRule(rule config.WorkspaceArchiveRule) config.WorkspaceArchiveRule {
	rule.Archive.Manifest, rule.Archive.ManifestSHA256 = "", ""
	rule.Archive.ExpectMountSource, rule.Archive.ExpectFSType = "", ""
	rule.DependentRoots = []string{}
	rule.LocalRetention, rule.LocalExpiryEnabled = "", false
	rule.Mentions = nil
	return rule
}

// PolicyScope is the host scope a policy grants one rule: its dependent roots
// (every inventory root when unset), protect.name_patterns and the deep-size
// entry bound.
func PolicyScope(policy config.Policy, rule config.WorkspaceArchiveRule) Scope {
	scope := Scope{ProcRoot: policy.Collectors.ProcRoot, SearchRoots: append([]string(nil), rule.DependentRoots...),
		SensitiveNames: policy.Protect.NamePatterns, PublishedNameMatches: policy.Protect.AllowsPublishedNameMatches(),
		MaxEntries: policy.Limits.DeepSizeMaxEntries, NoEntry: policy.Protect.Guard()}
	if len(scope.SearchRoots) == 0 {
		for _, root := range policy.Roots {
			scope.SearchRoots = append(scope.SearchRoots, root.Path)
		}
	}
	return scope
}

// BindingScope is PolicyScope for binding rule's local unit. A category
// archive rule (owner prefixed config.CategoryOwnerPrefix) checks dependents
// through one index shared by every category rule of an observation, walked
// once from its search roots under limits.dependent_index_max_entries rather
// than per tree under deep_size_max_entries; *shared holds that index, built
// on first use. Explicit rules keep their own walk.
func BindingScope(ctx context.Context, policy config.Policy, rule config.WorkspaceArchiveRule, procRoot string, shared **DependentIndex) Scope {
	scope := PolicyScope(policy, rule)
	scope.ProcRoot = procRoot
	if strings.HasPrefix(rule.Owner, config.CategoryOwnerPrefix) {
		if *shared == nil {
			*shared = BuildDependentIndex(ctx, scope.SearchRoots, policy.Limits.DependentIndexMaxEntries, scope.NoEntry)
		}
		scope.Dependents = *shared
	}
	return scope
}

// ScratchManifestVersion is the only scratch manifest layout accepted.
const ScratchManifestVersion = 1

// ScratchEntry is one observed depth-1 entry of a scratch directory.
type ScratchEntry struct {
	Name string `json:"name"`
	// Type is the entry's own member type (dir, file or symlink).
	Type     string            `json:"type"`
	Identity core.FilesystemID `json:"identity"`
	// CtimeNS is the entry's own ctime when observed; removal re-checks it
	// so a replacement that reuses the inode is never deleted.
	CtimeNS int64 `json:"ctime_ns"`
	Members int   `json:"members"`
	// SizeBytes sums the sizes of the regular files in the entry.
	SizeBytes int64 `json:"size_bytes"`
	// NewestMtimeNS is the newest mtime of any member; idle is measured from
	// it. ctime is not: systemd-tmpfiles-clean restores the times of what it
	// scans, which bumps their ctime daily. ctime still anchors the
	// unchanged check and removal.
	NewestMtimeNS int64 `json:"newest_mtime_ns"`
	// Sensitive names the first member whose name matches the built-in
	// secret screen or protect.name_patterns: the entry stays local.
	Sensitive string `json:"sensitive,omitempty"`
	// Refusal explains why the entry cannot be archived or deleted
	// faithfully: a socket, fifo or device, a mount crossing, extended
	// attributes or Git history outside it.
	Refusal string `json:"refusal,omitempty"`
	// Shape names the built-in regenerable shape (config.ScratchShapes) the
	// entry was observed as, exactly; empty for every other entry. A shape
	// entry is never archived.
	Shape string `json:"shape,omitempty"`

	// socket is a shape entry's observed socket file identity.
	socket core.FilesystemID
	inv    scratchInventory
}

// The fixed members of a config.ScratchShapeChromeSingletonLock entry.
const (
	ChromeSingletonCookie = "SingletonCookie"
	ChromeSingletonSocket = "SingletonSocket"
)

// ShapeSocket returns the entry-relative path and observed identity of a
// shape entry's socket, which must not be listening when the entry is
// removed; ok is false for every other entry.
func (e ScratchEntry) ShapeSocket() (path string, id core.FilesystemID, ok bool) {
	if e.Shape == config.ScratchShapeChromeSingletonLock {
		return e.Name + "/" + ChromeSingletonSocket, e.socket, true
	}
	return "", core.FilesystemID{}, false
}

// UnixListeners holds the inode of every file a listening Unix socket is
// bound to, as sock_diag reports it: its low 32 bits, and no device that a
// statx device could be compared with (btrfs subvolumes and overlayfs report
// another one). A file elsewhere that merely shares those bits also counts
// as listening, which can only keep an entry, never remove one.
type UnixListeners map[uint32]bool

// Bound reports whether a listening socket may be bound to the file id.
func (l UnixListeners) Bound(id core.FilesystemID) bool { return l[uint32(id.Inode)] }

// ScratchManifest is the durable receipt of one scratch run's verified
// archive. Member paths start with their entry name.
type ScratchManifest struct {
	Version          int               `json:"version"`
	RunID            string            `json:"run_id"`
	ScratchDirectory string            `json:"scratch_directory"`
	Entries          []string          `json:"entries"`
	ArchiveDirectory core.FilesystemID `json:"archive_directory"`
	MountSource      string            `json:"mount_source"`
	FSType           string            `json:"fstype"`
	TarFile          string            `json:"tar_file"`
	TarBytes         int64             `json:"tar_bytes"`
	StreamSHA256     string            `json:"stream_sha256"`
	ReadbackSHA256   string            `json:"readback_sha256"`
	ContentBytes     int64             `json:"content_bytes"`
	Members          []Member          `json:"members"`
	CreatedAt        time.Time         `json:"created_at"`
	VerifiedAt       time.Time         `json:"verified_at"`
}

// ScratchArchiveName names one run's archive files.
func ScratchArchiveName(runID string) string { return "scratch-" + runID }

// ArtifactManifestVersion is the only artifact batch manifest layout
// accepted.
const ArtifactManifestVersion = 1

// ArtifactFile is one observed regular file inside a session folder of an
// omp_session_artifacts root. Path is relative to the root
// ("<project>/<session>/..."); the archive keeps it as the tar member name.
type ArtifactFile struct {
	Path       string            `json:"path"`
	Identity   core.FilesystemID `json:"identity"`
	Size       int64             `json:"size"`
	ModifiedNS int64             `json:"mtime_ns"`

	st artifactState
}

// VerifiedArtifact is the exact state of a file whose contents were just
// verified against its archive; Same and SameCopy compare it in full.
type VerifiedArtifact struct {
	st artifactState
}

// ArtifactSkip is a session folder entry that is never an artifact unit
// (symlinks, other file types, hard links, sensitive names, extended
// attributes, mount crossings), with the reason.
type ArtifactSkip struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// ArtifactMember is one archived file: its manifest member (Path relative to
// the root, with its SHA-256) and the identity it was archived from.
type ArtifactMember struct {
	Member
	Identity core.FilesystemID `json:"identity"`
}

// ArtifactManifest is the durable receipt of one verified artifact batch
// archive: one session folder's files, each a regular file member named by
// its path relative to Root.
type ArtifactManifest struct {
	Version          int               `json:"version"`
	Name             string            `json:"name"`
	Root             string            `json:"root"`
	Session          string            `json:"session"`
	ArchiveDirectory core.FilesystemID `json:"archive_directory"`
	MountSource      string            `json:"mount_source"`
	FSType           string            `json:"fstype"`
	TarFile          string            `json:"tar_file"`
	TarBytes         int64             `json:"tar_bytes"`
	StreamSHA256     string            `json:"stream_sha256"`
	ReadbackSHA256   string            `json:"readback_sha256"`
	ContentBytes     int64             `json:"content_bytes"`
	Members          []ArtifactMember  `json:"members"`
	CreatedAt        time.Time         `json:"created_at"`
	VerifiedAt       time.Time         `json:"verified_at"`
}
