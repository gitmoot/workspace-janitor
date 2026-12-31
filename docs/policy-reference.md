# Policy reference and isolated examples

Start with the [annotated policy](policy.example.yaml); run `janitor policy check` against the intended config. [Safety boundaries](threat-model.md) apply regardless of policy, and [recovery](recovery.md) covers mutations. This reference is for policy **version 1**.

## Resolution and validation

The policy defaults to `<config-dir>/policy.yaml`; `--policy` overrides `JANITOR_POLICY`. Config, state, and cache directory precedence is CLI flag, `JANITOR_*_DIR`, `XDG_*_HOME`, then the home-based default (see [README configuration](../README.md#configuration)). A missing policy uses built-in defaults; a present but unreadable, empty, malformed, multi-document, unknown-field, or invalid policy fails rather than falling back. The YAML is decoded over defaults: omitted keys retain defaults, while explicit zero/false/empty values are validated as written. Paths beginning `~` expand against the resolved home; absent home plus fully overridden directories requires an explicit root in a policy. Use `janitor status` to inspect resolved sources.

| Section | Meaning |
| --- | --- |
| `roots` | Discovery paths, `max_depth`, symlink and filesystem traversal, `report_only` (no mutations under that root), `report_new_entries` (report new direct children; see [New root entries](#new-root-entries)). With `cross_filesystem: false`, a mount point inside a root is listed but neither the metadata walk nor deep sizing enters it; its deep size is reported as unknown, never as a measured total: `size_is_lower_bound: true` with an `unknown:deep_size_partial` observation, and `size_bytes` is 0 only because nothing behind the boundary was counted. Do not use a mounted archive or network share as part of a local root. |
| `protect` | Additive protected paths and basename patterns; built-in credential names, Gitmoot home, state and effective quarantine remain protected. |
| `retention` | Default quarantine period (`none`, `3d`, `7d`, `30d`, `90d`, `permanent`), quarantine directory, and separate deletion opt-in. `archived` (same values; unset follows `default`) is the quarantine period of items whose receipt records a verified archive of their content, so they stay restorable from it: a released workspace or category item whose quarantined snapshot carries a workspace archive binding (manifest and SHA-256), or an `omp_session_artifacts` file whose receipt names its verified batch. `none` expires them at the next expiry. It is measured from the move and the current value applies at every expiry, so changing it also shortens or extends the hold of items already in quarantine. It never relaxes expiry: the archive is re-bound or re-verified, and in-use, keep, `local_retention`/`local_expiry_enabled` and safety checks still apply. `janitor apply --expire` lists items due only because of it under `archived_retention_due`. |
| `prevention` | Deep-scan interval, disk alert thresholds/cooldown, per-filesystem capacity targets, and opt-in automatic quarantine and expiry; a policy never installs a timer. |
| `canonical_roots`, `classification`, `ownership`, `gitmoot` | Canonical project locations, literal project markers and name signals, foreign ownership checks, and read-only Gitmoot ledger location. |
| `owners` | Decision owner role of arbitrary paths, for reports and `explain` only. Never approves, releases, protects or unprotects anything. See [decision owners](#decision-owners). |
| `caches` | Exact declared cache roots; `action` is `keep`, `quarantine`, `delete_candidate`, or `investigate`. Omitted action means `investigate`; TTL/size bounds need complete evidence for directories. Dedicated irreversible prune has further restrictions. |
| `jev` | Disabled by default; model, endpoint, key **environment variable name**, request bounds, thresholds, caching and redaction. See [privacy](privacy.md). |
| `collectors`, `limits`, `safety` | Explicit collector sources, bounded work/timeouts, and destination headroom. `allow_cross_filesystem_quarantine` does not enable a copy path: the Linux action engine still refuses cross-filesystem quarantine. `limits.archive_verify_timeout` (default `30m`, at most `24h`) bounds each full workspace archive verification on its own; see [workspace archive local expiry](#workspace-archive-local-expiry). `collectors.herdr` (off by default) protects OMP sessions live herdr agents resume; see [live herdr agent sessions](#live-herdr-agent-sessions). `collectors.docker_socket` (default `/var/run/docker.sock`) protects what Docker containers use; see [Docker containers](#docker-containers). |

Safety is a first-precedence veto. Protected paths/canonical roots precede explicit cache rules, then built-in classification and investigate fallback. Within a tier, safer action wins, independently of YAML order. No policy field waives a core protection or enables generic direct deletion. `follow_symlinks` changes discovery, not symlink-containment safety. `delete_candidate` needs an exact cache rule and, for official pruning, a dedicated owned/idle cache plus an approved action, configured absolute supported executable, and a distinct confirmed `apply --prune` call. `retention.delete_enabled` alone never expires an item; a confirmed expiry also needs elapsed retention and fresh complete checks.

## Docker containers

A container's processes run with their working directory and root inside the
container, so the process collector never sees the host directory a Compose
project runs from. The service collector therefore asks the Docker Engine API
at `collectors.docker_socket` (default `/var/run/docker.sock`) once per scan,
read-only: `GET /containers/json?all=1` over the unix socket, within
`limits.command_timeout` (the services collector's deadline; the request adds
none of its own) and a 32 MiB response bound. A redirect is not followed: only
the first answer counts. For every container, running or stopped (a stopped
Compose project restarts from its directory), these absolute paths are blocking
service references:

| Container data | Signal |
| --- | --- |
| Label `com.docker.compose.project.working_dir` | `docker_compose_working_dir` |
| Each path of label `com.docker.compose.project.config_files` | `docker_compose_file` |
| Each path of label `com.docker.compose.project.environment_file` | `docker_compose_env_file` |
| `Source` of each `bind` mount (volumes are skipped), with everything under it | `docker_bind_mount` |

Paths are taken exactly as Docker reports them, whitespace included, and only
cleaned; `collectors.docker_socket` is likewise used verbatim. A path spelled
through a symlink is protected both as reported and as resolved, component by
component: a missing path still protects where it would be, and a dangling
symlink (a retired compose file) protects where it points. Entries are matched
by spelling, so a path whose real location lies under a root spelled through a
symlink (an inventory root, a stale-report or archive category root, or a
scanned root) is also protected as spelled under that root; a bind of an
ancestor of such a root protects the whole root. A bind of `/`, reported
directly or through a symlink, exposes the whole host to the container and
protects every entry. Compose joins the paths of a list label with unescaped
commas, and a path may contain a comma: a fragment that is not absolute
continues the previous path (`/work/config,blue/compose.yml` is one path),
and an absolute fragment starts a new one. That split is certain only when
the previous path followed by a comma names nothing (no such entry, a path
under a file, a name too long) once its directory is resolved like any other
path: a dangling symlink is followed to its target and a deleted directory
is taken as spelled, so files of a removed project still split. Otherwise
(that entry exists as anything at all, a file, directory or symlink of any
kind, or its directory cannot be resolved) the label is ambiguous: its split
paths are still referenced, but the evidence is incomplete.

The evidence names the container and its state, for example `docker container
app_db (running) compose working_dir`; a resolved path adds `through` and the
reported one, and a path spelled under an aliased root adds that root. A socket
that does not exist means the host has no Docker: nothing is referenced and the
evidence stays complete. Any other failure (permission denied, refused
connection, timeout, an answer other than 200, a body that is not a JSON array
or exceeds the bound, a list label that does not begin with an absolute path
or is ambiguous as above, a path or root whose symlinks cannot be resolved)
leaves the service evidence incomplete, which refuses every removal and makes
`report stale` suggest nothing. Run the janitor as a user that may read the
socket (root or the `docker` group), or set `docker_socket: ""` to disable
Docker evidence explicitly.

## Capacity targets

`prevention.targets` is empty by default. Each target names an existing configured
inventory root exactly once; at most 64 targets are accepted. Targets on one
filesystem combine the strongest thresholds, not their sum.
Warning and recovery thresholds remain independent when roots share a device:
a zero-margin root's larger warning target cannot delay another root's satisfied
recovery threshold.

| Field | Meaning |
| --- | --- |
| `path` | Root path, expanded using the same home/path rules as `roots`. |
| `target_free_bytes` | Positive desired available bytes; with zero recovery margin this is the warning threshold, not an admission requirement. Decimal 20 GB is `20000000000`. |
| `reserve_free_bytes` | Explicit nonnegative critical reserve, no greater than the configured target. There is no implicit percentage floor. Decimal 10 GB is `10000000000`. |
| `recovery_margin_bytes` | Nonnegative hysteresis margin. Zero disables hysteresis: `recovery_bytes` equals `reserve_bytes`, and admission clears at the reserve itself. Positive margins retain target-plus-margin recovery; target plus margin must fit a signed 64-bit byte count. |

`prevention.capacity_interval` defaults to `1m` and accepts `1s` through `1h`.
Persisted scans, cycles, and watcher timer ticks share a serialized due check and
sample. `scan --no-store` does not sample or update pressure. The snapshot uses
one SQLite row, survives restart, and expires after twice the interval.
The watcher samples even without directory events; restart it after policy changes.

States are `target_recovered`, `cleanup_needed`, `critical`,
`no_safe_reclaim`, and `measurement_unknown`. Below reserve is critical.
With zero recovery margin, below target is a warning (`cleanup_needed`,
`admission_hold=false`); prior critical, unknown, or exhausted cleanup cannot
keep admission held once a fresh observation reaches the reserve. Equality at
the reserve is allowed, and equality at the target is not a warning.
Positive recovery margins retain target-plus-margin hysteresis and exhausted
recovery holds. Unknown observations hold admission in both modes.
`available_bytes` excludes filesystem-reserved blocks. Unreadable roots,
inconsistent volume observations, stale snapshots, and backward clocks cannot
report healthy capacity. Unknown byte values are JSON `null`, never zero.

`janitor --format json status` returns `data.capacity` with `sampled_at`,
`valid_until`, `policy_hash`, and `volumes`; each volume includes its device/root
identity, thresholds, state, `admission_hold`, and reason. Status is read-only;
missing data or a changed policy returns unknown until a fresh sample exists.
Admission pollers should run `janitor --format json status --capacity`: the
same `status` envelope and the same `data.capacity`, with `build`,
`contract_version`, `paths`, and `policy`, but no `store.stats`,
`store.model_usage`, or `inventory_report` (null). It opens the database
read-only and reads one row, so it neither migrates nor waits on a writer; a
missing database or a schema this build does not expect returns unknown.
`cycle`, stored `scan`, and watcher reports also include the snapshot. This is
an advisory contract, not deletion authority or an enforced job admission gate.
Archive/restore allocations separately retain a decimal 10 GB destination
reserve, rather than the old filesystem-size-dependent 5% floor. Consumers
must enforce their own fresh admission and routing checks. For the 20 GB / 10 GB
policy, read canonical `target_bytes` for warning/E2B-only routing and
`reserve_bytes` for the hard floor; remote execution does not exempt local writes.

## Archive-only roots and versioned work

A root with `archive_only: true` is report-only for every ordinary rule: no
cache, worktree, scratch or quarantine rule may act on its entries. Only an
owner-approved `workspace_archive_categories` entry for that root may archive
a direct child, using the normal verified copy (copy, read every member back,
manifest, restore command). Once the archive exactly binds the local tree,
the protection lifts for that tree only and the ordinary quarantine and expiry
flow removes it. `archive_only` cannot be combined with `report_only`, and no
explicit `workspace_archives` rule or `prevention.cache_trims` path may overlap
an archive-only root (a `docker-builder` trim is checked against
`/var/lib/docker`). Before running a provider, the cycle and the watcher also
resolve symlinks in the trim path and in every archive-only root and refuse a
trim that reaches one; a path or root that exists but cannot be resolved also
refuses the trim. A `docker-builder` trim additionally asks the daemon for its
data root (`docker info --format {{.DockerRootDir}}`) and is refused when that
root is inside an archive-only root or cannot be determined. Protection follows path containment in any
archive-only root, not which root a scan walked from, so an ordinary ancestor
root cannot bypass it.

Every category safety check still applies to archive-only entries, including
the in-tree secret screen (built-in names plus `protect.name_patterns`): a
tree containing credential material is refused and stays in place, so it is
never copied off-host. The one exception is published tracked content that is
not a built-in secret name, under
[`protect.published_name_matches: allow`](#published-tracked-protected-names).

Category kind `versioned_work` selects plain directories directly inside a
root whose base name matches `match`, a pattern with exactly one `*`. The
leading digits of the text the `*` matches are the version, so
`admin-v*-work` reads `admin-v0116-reset-r5-work` as 116. Every folder of the
`keep_newest` highest versions present stays local; older ones are archived.
This is re-checked before any archived version is quarantined or expires: a
version counts as kept while fewer than `keep_newest` higher versions are
present, even if its own folder is already in quarantine.
Minimum `idle` is `1d`, so a folder written today is still kept. Folders in
the root that do not match fall under any other category for that root.

## Standing cache trims

`prevention.cache_trims` keeps live shared caches within a bound. Each
cycle runs every trim once, after its scan and before expiry, and the watcher
re-runs them every `prevention.cache_trim_interval` (default `15m`, accepted
`1m` through `2h`) so a busy cache cannot regrow to the disk floor between
cycles. A run trims only a cache over its bound. The cycle and the watcher
share a lock (`trim.lock` in the state directory); a run that finds another
trim in progress is reported as `skipped_trim_running`. The watcher emits a
`cache_trim` report only when a trim acted, was skipped or failed; a failed
trim is retried next interval and never stops the watcher. This is a
deletion authority; configure it only with the owner's approval.

| Field | Meaning |
| --- | --- |
| `kind` | `go-build`, `docker-builder`, `docker-images`, `go-mod`, `pnpm-store` or `cargo-target`; nothing else is accepted. |
| `path` | `go-build`, `go-mod`, `pnpm-store`, `cargo-target` only: the absolute shared cache (or cargo target) directory. The Docker kinds take no path. |
| `path_glob` | `cargo-target` only, instead of `path`: an absolute path whose last element is a Go `filepath.Match` pattern under a literal directory other than `/`, for example `/root/.cache/*-target`. Every cargo target directory directly in that directory whose name matches is trimmed as if listed with `path`, each under `max_bytes` and `min_idle`. |
| `binary` | Absolute path of the official `go`, `docker` or `pnpm` executable. For `go-mod` and `pnpm-store` it may not lie inside `path`. `cargo-target` runs no command and takes no binary. |
| `max_bytes` | Positive bound. Optional for `docker-images` (see below). |
| `min_age` | `docker-images` only, required: a whole number of hours, at least `24h`. |
| `min_idle` | `cargo-target` only, optional (default and `0`: `1h`): the trim waits until nothing in the target directory's top two levels changed for this long. |
| `keep` | `docker-images` only, optional: up to 64 `repo:tag` glob patterns (Go `path.Match` syntax: `*`, `?`, `[...]`; `*` does not cross `/`), for example `phobos-workspace-mcp:*`. An image with any tag matching a pattern is never removed. Patterns and tags are compared in Docker's short form (`nginx:1.27`, not `docker.io/library/nginx:1.27`); a pattern needs a non-empty repository and tag part and no digest. |

At most one trim per kind and path (or path_glob) is accepted.

- `go-build`: when the cache's allocated size exceeds `max_bytes`, runs
  `go clean -cache` with that exact `GOCACHE`, `GOTOOLCHAIN=local`,
  `GOENV=off` and `GOPROXY=off`.
- `docker-builder`: runs `docker builder prune --force --max-used-space
  <max_bytes>`. Docker removes only unused build cache, never images,
  containers or volumes.
- `docker-images`: removes old images nobody uses, each with one `docker
  rmi --no-prune <image ID>` (never `--force`, never by tag, never `docker
  image prune`; `--no-prune` stops Docker from also deleting untagged parent
  images, which were never checked). A candidate is an image (by ID) that:
  - no container, running or stopped, references
    (`docker container ls --all`);
  - was neither created nor last tagged within `min_age`;
  - has no tag matching a `keep` pattern;
  - no container was created from within `min_age`, according to the
    daemon's event history (`docker events --since <now-min_age> --until
    <now> --filter type=container --filter event=create --format json`).
    This is what keeps an image used only by short-lived containers
    (`docker run --rm`), which no container references between runs.

  The whole trim is refused (reported as `failed` with the reason; nothing
  is removed) when that event history:
  - cannot be read or parsed, or the command times out;
  - does not reach back to `now - min_age`. **The daemon keeps only its most
    recent 256 events in memory, and none from before it last restarted**,
    so on a daemon with routine activity (health checks, `exec` probes) the
    history typically covers minutes, not days. The report's
    `events_covered_since` shows how far back it reached;
  - holds any create event that names the image by tag or digest
    (`app:latest`) rather than by full image ID (`sha256:<64 hex>`).
    An event records the reference the container was created from, tags
    move on every build, tag or pull, and Docker keeps no tag history, so
    the image that tag named then cannot be known. **A host that starts
    containers by tag (`docker run app:latest`, compose) therefore refuses
    the trim** whenever such a container was created within `min_age`.
    An event that names a full image ID keeps exactly that image.

  On most hosts these rules keep the trim refusing; that is deliberate, as
  a guard that cannot see `min_age` back cannot rule out recent use. A
  persistent record of image IDs used, kept by the watcher, is planned
  (issue #206). Images that must survive regardless belong in `keep`,
  which is checked first.

  Candidates are removed oldest first (by the later of creation and last
  tag time, then ID). Docker refuses to remove an image with several tags
  by ID without `--force`, and a removal by tag cannot be bound to an image
  (the tag can move to another image between checking and removing it), so
  a candidate with several tags is kept and reported as
  `kept_multiple_tags`; that is not a failure. Immediately before each
  removal the trim checks again that no image build or pull runs, asks the
  daemon whether any container now uses the image (`docker container ls
  --all --filter ancestor=<ID>`; one that does keeps it, `kept_in_use`),
  and reads the image again by ID (`docker image inspect <ID>`): one whose
  tags or last tag time changed is kept (`kept_changed`), one that now has
  several tags too. Any Docker query that fails, or answers what cannot be
  parsed, stops the trim as `failed`; it is never taken as an answer. With
  `max_bytes` the trim runs only while the reclaimable image space that
  `docker system df --format json` reports exceeds it (Docker prints that
  figure to four significant digits), and stops as soon as it no longer
  does; without it every run removes every candidate. The report's sizes
  are that reclaimable space before and after, and `reclaimed_bytes` their
  difference. `images` lists every candidate with its tags, size, the
  `command` run for it, and `status`: `removed`, `failed` (with Docker's
  error; the trim then fails), `kept_in_use` (with the containers),
  `kept_multiple_tags`, `kept_changed`, `not_needed` (the bound was
  reached), `postponed` (a build or pull started) or `not_reached` (the
  trim stopped on a Docker error first). Containers, volumes, networks and
  build cache are never touched.
- `go-mod`: when the module cache's allocated size exceeds `max_bytes`, runs
  `go clean -modcache` with that exact `GOMODCACHE`, `GOTOOLCHAIN=local`,
  `GOENV=off`, `GOPROXY=off` and empty `GOFLAGS`. Go removes the whole
  module cache, including its read-only files and any toolchains Go
  downloaded into it; builds download what they need again.
- `pnpm-store`: when the store's allocated size exceeds `max_bytes`, runs
  `pnpm store prune --store-dir <path>`, which removes only packages no
  project references (and pnpm's cached metadata). pnpm appends its store
  layout version to a store directory that does not already end in it, so
  `path` must be the versioned directory `pnpm store path` prints (for
  example `~/.local/share/pnpm/store/v11`); before pruning, the trim checks
  `pnpm store path --store-dir <path>` names `path` itself and fails
  otherwise. pnpm runs with the binary's directory first on `PATH`, so an
  nvm-, npm- or corepack-installed pnpm finds the `node` beside it.
- `cargo-target`: keeps a regenerable cargo build target directory (one
  shared through `CARGO_TARGET_DIR`, for example) within `max_bytes`. It
  runs no command (`cargo clean` needs the source tree); when the
  directory's allocated size exceeds `max_bytes` it removes what `cargo
  clean` would: the contents of each profile directory (every top-level
  directory holding a `.cargo-lock`, such as `debug` and `release`), the
  contents of `tmp`, and `.rustc_info.json`. It keeps the directory itself,
  its `CACHEDIR.TAG` and cargo's lock files (`.cargo-lock`,
  `.cargo-build-lock`, `.cargo-artifact-lock`). Other top-level entries
  (`doc`, per-target-triple directories) are not touched. The directory
  must be a cargo target directory: it holds cargo's `CACHEDIR.TAG` (a
  regular file starting `Signature: 8a477f597d28d172789f06886806bc55`),
  or, with no `CACHEDIR.TAG` at all, at least one profile directory (any
  real top-level directory holding a regular `.cargo-lock`, so custom
  profiles count as well as `debug` and `release`). Cargo writes the tag only into a target
  directory it creates itself, so a `CARGO_TARGET_DIR` that existed before
  the first build has none; the profile lock is the layout cargo always
  builds. A `CACHEDIR.TAG` of another tool, or a directory with neither, is
  refused and reported as `failed`.

  With `path_glob`, the glob's parent directory is opened once (only its
  own configured path is resolved) and each real directory directly in it
  whose name matches is opened through that descriptor without following
  symlinks and its identity recorded. Its trim opens the path again without
  following symlinks and refuses it (`failed`) when it is no longer that
  directory: a match replaced by a symlink or by another directory is never
  followed or trimmed. Whether a match is a cargo target is checked when its
  trim opens it: one that is not is left alone and reported as
  `not_cargo_target`, not as a failure; every other one is trimmed with
  every guard below, and reported under its own `path` with the
  `path_glob` that found it. A directory a `cargo-target` trim names by
  `path` is left to that trim. New target directories (another
  `herdr-*-target`) are covered without a policy change. A match that
  cannot be opened is reported as `failed` on its own; its siblings are
  still trimmed. Only a parent that cannot be opened or listed fails the
  whole glob.

  The trim is postponed (`skipped_in_use`, naming the reason in
  `active_users`) when:
  - anything among the directory, its entries and each profile directory's
    entries was modified within `min_idle`;
  - a process may use it (see below);
  - any cargo lock file in a profile directory is held: the trim takes an
    exclusive, non-blocking `flock` on each, and one held by a build (or
    that cannot be opened or locked) postpones it. The trim holds every
    lock while removing, so a build that starts meanwhile waits on cargo's
    own lock.

  The target and its profile directories are opened once, when validated,
  and locking and removal go only through those open directories. Holding
  the locks, before removing anything, the trim checks that `path` (opened
  again without following symlinks) and each profile name still are the
  validated directories, that each profile still holds a regular
  `.cargo-lock` (a held lock does not stop an unlink), and that it is still
  a cargo target directory; a
  directory replaced or moved meanwhile, or one that lost its lock file,
  fails the trim and nothing is
  removed. Removal never follows a symlink (a link is removed, never its
  target) and never crosses into another filesystem: an entry on another
  device, or a mount below one, is not removed and fails the trim, as does
  any other removal error.

  ```yaml
  - kind: cargo-target
    path: /root/.cache/herdr-net-target
    max_bytes: 4294967296  # 4 GiB
    min_idle: 1h           # the default
  - kind: cargo-target
    path_glob: /root/.cache/*-target  # every cargo target there
    max_bytes: 4294967296             # 4 GiB each
  ```

Trims with a `path` report `size_before_bytes`, `size_after_bytes` (the
allocated size) and `reclaimed_bytes`.

Immediately before running, the trim checks the process table
(`collectors.proc_root`). A Go toolchain command (`go build/test/vet/run/
install/generate/list/tool/get/mod`, `compile`, `link`, `asm`, `cgo`, `vet`,
`cover`), or any open handle under the Go cache, postpones the Go trim. Any
`go` command or `gopls` whose module cache resolves to `path`, any process
running an executable under it (a toolchain Go downloaded) or holding a
handle under it, postpones the `go-mod` trim. Both resolve the cache as Go
does: the process environment, then the go env file (`GOENV`, else
`$XDG_CONFIG_HOME/go/env` or `$HOME/.config/go/env`), then `$GOROOT/go.env`
(`GOROOT` from the env file, the process, then its executable); `GOCACHE`
defaults to `$XDG_CACHE_HOME/go-build` or `$HOME/.cache/go-build`, and
`GOMODCACHE` to the first `GOPATH` entry plus `/pkg/mod`, with `GOPATH`
resolved the same way and defaulting to `$HOME/go`. A process whose cache
cannot be determined (a relative `GOENV`, no `HOME`, an unreadable file, an
empty first `GOPATH` entry) counts as a user. Any running pnpm (the `pnpm`
or `pnpx` executable, or `node`, `corepack`, `npm`, `npx` or `bun` running
one) or a handle under the store postpones `pnpm-store`. An image build
(`docker build`, `docker buildx build`, `bake`, `buildctl build`) postpones
the Docker build cache prune; an image build or pull (`docker pull`,
`docker image pull`, `docker compose pull`, `docker-compose pull`) postpones
the image removal. Any process postpones `cargo-target` whose
`CARGO_TARGET_DIR` or `CARGO_BUILD_TARGET_DIR` (in its environment, even a
shell that only exports it) or `--target-dir` argument names `path`
(relative to its working directory), whose working directory, executable or
any open handle lies inside `path`, or that is `cargo`, `rustc`,
`clippy-driver` or `rustdoc` working at or below the parent of a `path`
named `target` (cargo's default `<workspace>/target`). A postponed trim is
reported as `skipped_in_use` and retried next cycle; it is not an error. A
process that cannot be inspected counts as a user. A trim command that
fails is reported and makes the cycle exit non-zero. Results appear as
`cache_trims` in the cycle report.

No trim may target an archive_only root. Validation checks the path, or for
the Docker kinds Docker's default data root `/var/lib/docker` (and for
`docker-images` containerd's default root `/var/lib/containerd`, where the
containerd image store keeps image content and snapshots). Before each run
the trim also checks the data root `docker info` reports and, for
`docker-images`, the top-level `root` of `/etc/containerd/config.toml`
(decoded as TOML; the default when the file does not exist). Anything it
cannot resolve refuses the trim, as does a config that cannot be read or
parsed or whose `root` is not a non-empty absolute path string.

Do not also configure a `caches` quarantine rule for a cache that has a
trim: the quarantine is refused whenever a build writes the cache.

## Low-disk trigger

`prevention.low_disk` runs the rebuildable-cache cleanup from the watcher as
soon as free space drops below a threshold, instead of waiting for the daily
cycle. It is off by default (no `path`).

| Field | Meaning |
| --- | --- |
| `path` | Absolute path on the filesystem to watch, for example `/`. |
| `min_free_bytes` | Positive threshold: the trigger fires while the filesystem's available bytes are below it. Decimal 20 GB is `20000000000`. |
| `check_interval` | How often the watcher measures it (default `1m`, accepted `1s` through `1h`). |
| `min_interval` | Least time between two runs (default `30m`, accepted `1m` through `24h`). The last run time is kept in `low-disk.json` in the state directory, so a restarted watcher keeps the limit. |

A run does exactly this, and nothing else:

1. Every `prevention.cache_trims` entry except `docker-images` (images are
   not a rebuildable cache), at its usual bound and with every usual guard.
2. The size-bounded cache rules: each `caches` rule with `action:
   quarantine`, a `max_bytes` bound and no `ttl`. With
   `prevention.auto_quarantine` it runs a deep scan, plans it from rules
   alone, approves only the quarantine actions those rules decided, and
   moves them through the guarded apply (every revalidation: live process,
   service, credential, Gitmoot and protected-path guards). With
   `prevention.auto_expire` (and `retention.delete_enabled`) it then
   expires the receipts that quarantine created, through the guarded
   expiry. A rule with `retention: none` therefore frees its bytes in the
   same run, as in the daily cycle; a rule with a longer retention is only
   quarantined (the daily cycle expires it when its retention ends).

No workspace archive, archive category, other quarantine or other expiry
runs. Bounds are the rules' own: the trigger acts sooner, never deeper.

A run needs the scan lock and the apply lock free; while a cycle, an
apply or a watcher scan holds either, it is skipped
(`skipped_cycle_running`, reported once) and retried at the next check,
and it does not count against `min_interval`. The watcher reports each run
as reason `low_disk` with `low_disk` (free bytes before and after, the
rules applied, the quarantine and expiry reports and any `refusals`) and
`cache_trims`. A run's failure is reported and never stops the watcher.

This is the owner's 2026-11-18 change to directive 377778 ("deletes nothing
because of capacity"): low capacity may now trigger the rebuildable-cache
trims and size-bounded cache rules above, and nothing else.

## Capacity warning notification

`prevention.notify_command` (empty by default) is run when the watcher's
capacity sample first finds a target volume with fewer than
`prevention.notify_below_bytes` available, with one message appended as its
last argument, for example:

```yaml
prevention:
  notify_command: [/usr/bin/env, GITMOOT_ORG_ROLE=workspace-janitor, /root/.local/bin/gitmoot, message, send, jarvis]
  notify_below_bytes: 40000000000   # decimal 40 GB
  notify_cooldown: 6h
  notify_timeout: 30s
```

`notify_below_bytes` is informational only. It is its own threshold, not a
capacity target: it changes no `capacity.volumes` state, admission hold or
reason, and it is not part of the capacity `policy_hash` that admission
pollers such as Gitmoot pin. Raising it never moves work elsewhere or
changes admission; `target_free_bytes` and `reserve_free_bytes` keep that
role. `notify_command` and `notify_below_bytes` require each other.

It is edge-triggered: one run per transition below the threshold, not one
per sample. Every published sample updates the transition state at once,
even while a run is in progress, so a recovery followed by a new fall below
the threshold during a run is a new episode; only the runs themselves are
coalesced. A successful run marks the episode it was for. `notify_cooldown`
(default `6h`, accepted `1m` through `168h`, measured in sample time) is
the least time between two runs, so free space hovering at the threshold
does not repeat the warning; a failed run, or an episode that began during
a run, is notified once the cooldown has passed. The notifier runs beside the
capacity sampler and never delays publication. `notify_timeout` (default
`30s`, accepted `1s` through `5m`) bounds a run: the command runs in its own
process group, which is killed at the timeout and again once the command
exits, and its output is drained for at most 2 seconds after that, so a
child that keeps the output open cannot hold the notifier. The command's first element must be an absolute path;
it runs with the watcher's environment in `/`. It requires
`prevention.targets`, whose capacity sample it reads. Its state is kept in
`capacity-notify.json` in the state directory, so a restarted watcher does
not warn again. Each run is reported as reason `capacity_notify`.

## Bounded cache recovery

Automatic official pruning is off by default. `prevention.recovery.enabled`
requires capacity targets and enabled Git, process, and service collectors.
It does not authorize arbitrary deletion, Docker pruning, or backup cleanup.
Each eligible cache must already have an exact `delete_candidate` rule,
`dedicated: true`, and an absolute supported `official_binary`, plus:

| Cache `recovery` field | Required authority/bound |
| --- | --- |
| `owner` | Responsible artifact owner; unknown ownership stays protected. |
| `approval` | Owner's saved approval reference for this exact retired cache. |
| `rebuild_cost` | Human-readable consequence of losing cached objects. |
| `max_prune_bytes` | Positive whole-store allocated-byte ceiling. |
| `min_idle` | At least `1h`; complete recursive modification evidence is required. |

Supported automatic providers are offline uv/npm and a dedicated retired Go
build cache (`.cache/go-build`). Go runs `go -C <cache> clean -cache` with that
exact `GOCACHE`, local toolchain selection, and disabled Go environment/network
configuration. Module caches, active shared caches, source, credentials, and
backup repositories are not added as cleanup classes.

| `prevention.recovery` field | Default and bound |
| --- | --- |
| `enabled` | `false`; separate from quarantine/expiry opt-ins. |
| `max_stores` | `1`; at most 16 stores considered for allocated-byte measurement per pass. |
| `max_bytes` | `1073741824`; cumulative charged whole-store upper bounds, not provider promises. |
| `interval` | `24h`; at least `1h` between attempts at a store, persisted across restarts. |
| `time_budget` | `1m`; positive, at most `1h`, for recovery planning and provider work. Inventory retains its existing collector bounds. |

Recovery-enabled cycles request deep inventory. Oldest eligible stores are
considered first. Shared inodes, incomplete measurements, oversized stores,
active references, and exhausted budgets are refusals, not invitations to
switch to generic deletion. The ordinary plan/approval/apply path rechecks
safety and the allocated-byte ceiling immediately before provider execution.
Fresh capacity is measured before recovery and after each attempted provider;
reaching the recovery threshold stops the pass.

Process arguments and environments remain unread. As a conservative substitute
for unavailable per-cache producer leases, any running matching provider holds
its automatic recovery caches, even when its working directory is elsewhere.
Go holds include `gopls` and auxiliary tool processes, not only the `go` driver
or compiler; a long-lived language server can conservatively keep a cache held.
Any nonterminal Gitmoot job/task or an unreadable existing ledger also holds
automatic recovery caches: completion cannot be guessed from an unmatched
worktree path. A narrower producer-owned release contract is required before
loosening these holds.

The cycle's `recovery` report records owner, approval, rebuild cost, skips,
budget charges, stop reason, before/after store allocation, and before/after
filesystem availability. Net filesystem change may include concurrent writers;
it is not attributed solely to Janitor. Quarantine on the same filesystem is
not counted as reclaim. Official-prune receipts remain in
`official-prunes.jsonl`; a bounded SQLite row per attempted cache records its
cooldown and outcome. Failed/interrupted attempts require reconciliation and
a new owner approval; changing approval does not bypass cooldown.
If safe candidates or budgets end below target, `no_safe_reclaim` retains an
admission hold until measured recovery. These observations do not themselves
enforce admission in another service.

## Capacity reporting

`status` and `history` expose `data.inventory_report` in JSON and a bounded
summary in text. The daily `cycle` JSON record includes `inventory_report`
directly. Reporting never approves cleanup or releases a job-admission hold.

| Report field | Meaning and limits |
| --- | --- |
| `growth` | Apparent-size changes between matching deep observations, with scan IDs, timestamps, staleness and per-path reasons for unknown values. At most 64 changed/unknown rows; omitted rows are counted. |
| `new_entries` | Present only when a root sets `report_new_entries: true`; see [New root entries](#new-root-entries). |
| `store_budgets` | Declared logical-size thresholds, allocated prune caps, export-file caps, retention, owners and approval gaps. These have different units/scopes and must not be added or substituted for each other. |
| `activities` | Recent quarantine, expiry, official prune, verified archive/restore and recovery-decision outcomes. Fresh completions and replayed receipts have separate counts. |
| `unresolved_decisions` | Missing owners, approvals and other declared-policy decisions, and caches whose `max_bytes` cannot act because their size could not be measured. Existing recovery reports and activity `skipped` rows identify why actions stopped and who owns each decision. |

Metadata-only scans do not displace the latest deep observation. A growth
baseline needs the same roots, traversal settings, limits and sizing version,
non-overlapping observation windows, known matching identity/kind, and complete
size evidence. `configured_scope_mismatch` includes both changed configuration
and scans made with different CLI roots or bounds. Missing/incomplete evidence
is unknown, not zero growth. The two most recently completed deep scans and
the pair the report currently compares remain pinned during history
retention; a matching older baseline is not guaranteed. Directory rows may
overlap, so do not sum them.

Inventory measurements describe the scan, before any subsequent cycle actions.
Operation records describe later effects; they do not rewrite an old inventory
as if it were a fresh measurement. Concurrent writers can affect both.

`available_before_bytes`, `available_after_bytes` and `available_change_bytes`
are actual filesystem observations, **not recovery attributable to Janitor**.
`store_removed_allocated_bytes` is scoped namespace reduction, not proof that
physical blocks were returned. `estimated_reclaim_bytes` remains conditional on
safety revalidation. Move/copy activities report zero actual reclaim; expiry
and prune leave `actual_reclaimed_bytes` null when attribution is unproved.
A null measurement is unknown, never zero. An activity left `starting` has no
confirmed outcome: consult the authoritative cleanup/provider/archive receipt
before retrying.

The reporting journal retains at most 256 activities of at most 64 KiB each;
text output shows 16 and discloses the retained count. Recovery decisions retain
up to eight skipped-path/owner/reason rows and count omissions. This reporting
bound does not delete authoritative audit records or shrink the SQLite file.
Schema 10 adds reporting metadata; old observations without a recorded scope
cannot establish growth.

### New root entries

```yaml
roots:
  - path: /root
    max_depth: 1
    report_new_entries: true
```

`report_new_entries` on a root adds `inventory_report.new_entries` to
`status`, `history` and the daily `cycle` JSON, and a `new root entries:`
block to their text output. It lists the root's direct children that the
latest deep scan saw and its comparable predecessor did not, so an operator
can see what was newly put at the top of a shared directory and by whom.
It is a flag on the root rather than a separate list of paths because the
entries come from that root's own inventory: it cannot name a path no scan
observes, the root path is already validated as canonical, and it cannot drift
from `roots`. Like `owners`, it is information only and is excluded from the
plan's policy digest; it never moves, deletes or messages anything.

The baseline is the growth comparison's: `status` is the `growth` status, and
anything other than `compared` (`no_comparable_baseline`,
`configured_scope_mismatch`, ...) lists nothing rather than every child as
new. The comparison must also be between deep scans: when none exists, growth
falls back to frequent metadata-only scans, and the report says
`no_comparable_deep_baseline` instead of listing anything.
`previous_discovery_incomplete` also lists nothing: a path a bounded or
failed walk did not see is unobserved, not absent. Comparison is by path, so a
child replaced under the same name is not new. Up to 100 entries are listed,
sorted by path; `total` and `omitted_entries` count the rest. Until the next
deep scan, later reports repeat the same pair.

| Entry field | Meaning |
| --- | --- |
| `type` | `dir`, `file`, `symlink`, `repo`, `worktree` (linked Git worktree) or `special`. `repo`/`worktree` need the Git collector. |
| `created_at`, `created_at_source` | Birth time (`birth`) where the filesystem records one, else inode change time (`ctime`, which later changes also move); `replaced_since_scan` or `unavailable` leave it null. |
| `apparent_bytes`, `size_is_lower_bound` | Deep apparent size when measured; null when unknown. |
| `attributions` | Best-effort evidence of who made or uses the entry, each with its `source`. None proves the creator. |

Attribution sources, all read-only:

- `policy_owner`: the decision owner a cache rule, evidence export or
  `owners` entry names, exactly as in [Decision owners](#decision-owners).
- `gitmoot_ledger`: the role Gitmoot's ledger names for jobs/tasks whose
  `worktree_path` is exactly the entry (`tasks.disposal_escalation_role`,
  `jobs.dispatched_by`); `contested` or `unknown` when it names several or none.
- `linked_worktree`: the main repository of a linked Git worktree.
- `omp_session_process` / `process_cwd`: a live process (from
  `collectors.proc_root`, only with `collectors.processes: true`) whose
  working directory is the entry or inside it at report time. A process
  whose executable or `argv[0]` is named `omp` and that was started with
  `--resume=<session.jsonl>` is named by its session directory; any other by
  its command name, whatever its arguments. At most eight per entry. The
  process table is read under the process collector's bounds
  (`limits.max_dir_entries` processes, `limits.command_timeout`); a command
  line is read without blocking and at most 64 KiB. When a bound is hit the
  `attribution` line says `incomplete`, and a timed-out read attributes no
  process at all.
- `none` with value `unknown`: no source names anyone.

`attribution` states, per source, what could be read. An unavailable Gitmoot
ledger or process table attributes nothing; that is never read as "nobody".

### Scan history retention

Every persisted scan stores its whole inventory (about 3,300 rows and 6 MB
with indexes on a typical host), and the watcher persists one every few
minutes, so history must be bounded. A scan is kept while any of these holds:

- it is the latest scan, a running scan, or one whose stored timestamps or
  collector reports cannot be parsed (kept for investigation);
- it is one of the newest `prevention.history.keep_recent` scans (default
  `12`, accepted `1`..`1000`);
- it is the newest completed scan of one of the last
  `prevention.history.keep_days` UTC days, today included (default `14`,
  accepted `0`..`366`);
- it is one of the two most recently completed deep scans, or a scan the
  growth report compares now;
- it holds the latest plan, or a plan from which an active (`prepared`,
  `quarantined` or `investigate`) cleanup receipt came.

Every other scan is deleted with its inventory, plans, actions, approvals and
measurements. Cleanup receipts are never deleted: each carries its own entry
and action snapshot, which is what `restore`, expiry and `explain` read, so a
terminal (`restored`, `deleted`, `superseded_by_original`) receipt does not
pin its plan's scan. A scan named by a completed-cycle, advisory or model-usage
record keeps its row for that record, but its inventory and plans are
released; reading that inventory reports that retention released it.

The defaults keep at most about 30 inventories (12 recent, 14 daily, the deep
baselines and the few plans active receipts depend on), roughly 200 MB on a
host whose scans hold 3,300 entries, against the 2.9 GB that a few weeks of
watcher scans reached under a count-only bound.

After each persisted scan commits, best-effort trimming removes at most two
eligible scans, oldest first, one scan per transaction with a brief pause
before each so other writers are not starved. `janitor history --confirm` and
every `cycle` drain the rest the same way, one scan per transaction. The cycle
then reclaims the freed file
space: when free pages are at least 25% of `janitor.db`, and the database's
filesystem has free at least the larger of the file size and twice its live
pages, plus `safety.min_free_bytes`, it runs `VACUUM` and truncates the WAL.
Otherwise, when a confirmed apply, restore or archive holds the apply lock, or
when another writer holds the database past SQLite's busy timeout, the cycle
report's `history.space.skipped` says why, and freed pages are reused by later
scans. SQLite builds the vacuum's temporary copy in `SQLITE_TMPDIR`, `TMPDIR`
or `/var/tmp`; the guard measures the database's filesystem, so keep that
directory on it. The vacuum holds the scan lock, the apply lock and SQLite's
write lock while it rewrites the file, so no confirmed filesystem mutation
waits on it; only the cycle runs it, never the watcher.

## Decision owners

`owners` is empty by default. Each entry names the role that decides about one
path and everything under it, so reports can name someone instead of
`unassigned` or the coordinator:

```yaml
owners:
  - path: /root/adspower2
    owner: adspower
    note: live fleet API + dashboard
```

| Key | Contract |
| --- | --- |
| `path` | Required. An absolute path (`~` expands; the result is cleaned), unique across `owners`. It covers itself and everything under it. Entries may nest: the longest matching path wins, and a path that only shares a name prefix (`/root/adspower2-old`) is not covered. The path need not exist or lie under a root. |
| `owner` | Required. A role name, validated like `report.coordinator_role`: 1-64 letters, digits, `.`, `_` or `-`, starting with a letter or digit, and not `unknown`. |
| `note` | Optional free text for people reading the policy. |

**An owner is information, never authority.** It does not approve, release,
protect or unprotect anything, and it changes no plan action, safety verdict or
approval. Protection stays in `protect.paths` and `workspace_archive_keep`, and
a release stays a reply from the role itself. `owners` is therefore left out
of a plan's policy digest: adding, changing or removing an entry neither
changes a plan's identity nor voids its approvals.

Where an owner is shown, it resolves in this order:

- **Inventory report** (`owner` of `growth` and `store_budgets` rows) and
  `janitor explain`: an exact `caches` rule's `recovery.owner`, then an exact
  `evidence_exports` rule's `owner`, then the longest `owners` entry covering
  the path, then `unassigned`. `explain` prints the owner with its source, for
  example `owners[0] /root/adspower2` (JSON `data.owner.owner` and
  `data.owner.source`).
- **Stale-workspace report**: Gitmoot's registration and producer evidence
  first. If that ledger names a role, or names roles but no single routable
  one, the ledger decides. Otherwise the longest `owners` entry covering the
  item replaces the coordinator fallback: the item is grouped and addressed
  to that role, its `owner_evidence` names the entry, only that role may
  reply for it, and it gets the same suggestion as any owned item. A reply
  snapshots that owner, so changing the covering entry voids it like any
  other owner change. An item neither covers stays in the `unknown` group for
  `report.coordinator_role`.

A policy that uses `owners` is rejected as an unknown field by binaries that
predate it.

## Admission consumer hook

The read-only hook is `janitor --format json status`: require the supported
envelope schema, `kind: status`, and `data.capacity`. A consumer must validate
the configured policy hash, timestamps/cadence and every device needed by new
heavy work. Missing, stale, future, unsupported, unknown or incomplete coverage
must hold that work rather than assume health. Honour `admission_hold`,
including `no_safe_reclaim`; do not infer release from an increase in free space.
Release only after a fresh producer observation verifies hysteresis recovery.

This is a contract for an external consumer, not enforcement by Janitor.
Gitmoot integration is tracked in `gitmoot/gitmoot#2359` and remains default-off
pending real producer/consumer verification and staged approval. A consumer
must preserve urgent native messages and read-only diagnostics, never cancel
running jobs or stop unrelated services, and retain the existing independent
disk guard. A read-only label on an arbitrary executable is not an exemption.



## Worked fixture-only policies

Use a disposable fixture root and private config/state/cache directories, **not** your home or a real repository. These are separate minimal documents, not snippets to paste together. Replace `/tmp/janitor-fixture` only with another controlled absolute fixture location; no command below runs a mutation.

**Read-only inventory of a fixture:**

```yaml
version: 1
roots:
  - path: /tmp/janitor-fixture/repos
    max_depth: 2
    follow_symlinks: false
    cross_filesystem: false
    report_only: true
jev:
  enabled: false
```

With `report_only: true`, scan and plan can describe a path but cannot authorize its mutation. A symlink escaping this root remains unsafe even if symlink discovery is later enabled.

**Separately, an explicitly named regenerable fixture cache:**

```yaml
version: 1
roots:
  - path: /tmp/janitor-fixture/cache
    max_depth: 1
    follow_symlinks: false
    cross_filesystem: false
    report_only: false
caches:
  - name: fixture-build
    path: /tmp/janitor-fixture/cache/build
    action: quarantine
    retention: 7d
    max_bytes: 1048576
retention:
  quarantine_dir: /tmp/janitor-fixture/state/quarantine
  delete_enabled: false
jev:
  enabled: false
```

The cache rule only proposes quarantine when the logical-size bound is met; a directory needs a **complete deep-size scan** to satisfy that bound. Unknown/partial evidence leads to investigation, not approval. Even a matching rule requires a safe verdict, a stored approved action, and explicit confirmed apply. Keep the state directory outside discovery roots in a real configuration; this fixture path is separate from the cache root. Avoid reusing any fixture path that points into a real home, provider cache or Gitmoot tree.

## Ignored contents inside whole worktrees

Git-clean and published does not prove that ignored files can be recreated.
Before whole-worktree quarantine or expiry, Janitor walks descendants without
following links and compares each file with the Git index. Every untracked
file, including ignored credentials, evidence and lockfiles, preserves the
whole object unless a current explicit `caches` rule proves its location
regenerable. Directory names such as `node_modules` are not proof.

An approval must name a canonical path strictly **inside** the original
worktree and explicitly use `action: quarantine` or `action: delete_candidate`.
It must have neither `max_bytes` nor `ttl`: a bound-induced KEEP must not turn
into permission to delete the enclosing worktree. Rules for the worktree
itself, its parents or its quarantine destination do not approve descendants.
Overlapping preserving/bounded cache rules, report-only roots, protected paths
and credential/evidence name patterns take precedence, including inside an
otherwise approved cache (a `protect.name_patterns` match on a published
tracked file is resolved only as described in
[Published tracked protected names](#published-tracked-protected-names)). An
ignored symlink, nested Git repository, gitlink, special file or filesystem
crossing refuses cleanup.
The existing potentially-live database extension veto also applies to regular
descendant files, even tracked files or files inside an approved cache.

For example, only after independently establishing that **all** contents of a
synthetic build directory are disposable, an isolated fixture policy may use:

```yaml
caches:
  - name: explicitly-disposable-fixture-build
    path: /tmp/janitor-fixture/repos/app/build
    action: quarantine
    retention: 7d
```

Do not copy that assertion onto a real cache without establishing its contents
are regenerable. Unapproved content elsewhere in the tree still preserves it.
This does not change normal cache scheduling or enable deletion by itself.

The proof is bounded to 100,000 index records and traversed entries, depth 64,
16 MiB of Git output, and the configured Git timeout. Errors, unreadable
directories, cancellation and exceeded bounds preserve the object; no content
secret scanning occurs. Old inventories without a successful proof are
unknown. Actual quarantine and expiry always recompute under current policy,
including receipts created by older binaries. Receipt descendants retain their
original policy paths after Git-aware relocation; removing a cache approval
revokes expiry permission. Restore remains available after a proof refusal.

## Reviewed source-name exceptions

`source_name_approvals` is absent by default. A tracked, published file such as
`credentials.go` can still match a protected name. Tracking, a source extension,
or a secret scan never creates permission to remove it. Without an exact
authorized review record, the name remains protected, unless the operator has
set `protect.published_name_matches: allow` (next section), which resolves
such a match without a per-file record.

This optional policy adjudicates **one protected-name match**, not the containing
workspace's lifecycle or disposal permission. The operator must explicitly
authorize each reviewer's source-content scope and record the determination
that the exact bytes are ordinary source/documentation, not credential or
evidence payloads. A reviewer may be an authorized agent; do not describe that
as human review. Janitor neither authenticates the external review record nor
generates approvals. Protect the policy file as an administrative authority.

| Field | Contract |
| --- | --- |
| `source_name_approvals.generation` | Nonempty policy generation, at most 128 bytes. |
| `source_name_approvals.reviewers` | Explicit authorized issuer identities; at most 64 unique entries. |
| `source_name_approvals.files` | At most 64 exact file/pattern records; no directory, glob or repository-wide approvals. |
| `files[].repository`, `remote`, `path` | Canonical absolute **original checkout** path, exact credential-free HTTPS origin URL or canonical local origin path, and exact relative source/documentation file path. SSH origin forms are not supported for these records. |
| `commit`, `blob`, `sha256` | Full lowercase commit/blob IDs and SHA-256 of reviewed file bytes. The commit must be published according to local origin-tracking refs; its path's blob, current index blob and actual Git object hash must agree. No fetch occurs. |
| `name_pattern` | One configured `protect.name_patterns` rule matching this basename. Every matching protected-name rule needs its own record. |
| `reviewer`, `record`, `generation` | Authorized issuer, reference to the exact content review, and current policy generation. Store references, not credential contents. |
| `reviewed_at`, `expires_at` | Explicit timestamps; review must not be in the future and expiry must be strictly later than the current evaluation time. |

Only ordinary source/documentation extensions are eligible, and that is only
a negative filter. The file must be Git-tracked, regular, non-hardlinked, at
most 1 MiB, and match the index executable/type mode. Hidden path components,
secret containers such as `.env`, keys and credential JSON, databases, evidence
name matches, links, special files and mount crossings cannot be approved.
Explicit protected paths, report-only roots and preserving/bounded cache rules
still win. Dirty/stashed/unpublished state, consumers, lifecycle and capacity
gates remain independent.

Quarantine and expiry reopen and hash the actual file without following links,
check its identity before and after reading, and revalidate the record. The
complete approval policy is included in the safety fingerprint whenever used;
changing even another record invalidates an existing approval snapshot.
Unknown, missing, changed, ambiguous, revoked or expired approval preserves the
workspace. Restore remains available after refusal. No live approval entries
are installed by enabling this feature.

A protected-name refusal is reported as `policy_protected`, with a path and
rule but no file contents. It is not reported as broken Git metadata or a
collector failure. Actual metadata, I/O and bounded-proof failures retain their
existing fail-closed reporting.

## Published tracked protected names

`protect.published_name_matches` decides whether a `protect.name_patterns` or
`classification.evidence_names` match on content that is already published
still blocks whole-worktree quarantine and expiry and workspace archiving
(explicit `workspace_archives`, and the `pushed_clones`, `merged_worktrees`
and other `workspace_archive_categories` kinds). It is `refuse` by default
(also when omitted): every match blocks, as before. With `allow`, a match is
resolved, not waived silently, only on published tracked content. A **file**
is published tracked content when **all** of these hold:

- it is a regular file with exactly one link (no symlink, hard link or
  special file), at most 64 MiB;
- the checkout's own index tracks it at stage 0 as an ordinary file (`100644`
  or `100755`, agreeing with the file's executable bit);
- its bytes, hashed as a Git blob while its identity, links, size and times
  stay unchanged, equal the index blob;
- that entry (mode and blob) is the entry at the same path in `HEAD`;
- `HEAD` is on a remote-tracking branch. The worktree proof reuses the Git
  collector's publication measurement (nothing dirty, stashed, locked or
  unpublished, and `HEAD` still the measured commit); the archive screen
  requires the tree to be its repository's top level and
  `git rev-list HEAD --not --remotes` to be empty. Nothing is fetched. Every
  lookup ignores replace refs, grafts and the commit-graph, so `git replace`
  or `info/grafts` cannot make an unpublished commit or blob look published.

A **directory** whose own name matches (for example `Tools/tokens/` or
`internal/evidence/`) is resolved only when every file anywhere below it is
published tracked content as above, and it holds nothing untracked or
ignored (not even content an approved cache rule would otherwise cover), no
symlink, no nested repository and no special file. Empty subdirectories are
allowed. The walk uses the existing bounds (100,000 entries, depth 64, 16 MiB
of Git output, the Git timeout; `limits.deep_size_max_entries` for archives),
and a bound that is hit fails closed.

Anything else keeps the refusal exactly as with `refuse`: an untracked or
ignored file (for example a `.env` that is not in Git), a tracked file with
local edits, a file whose blob is only in a local commit, a file in a nested
repository, a file the bounded proof could not finish checking.
`protect.paths`, report-only roots, cache rules, the live-database veto and
every other gate are unchanged.

**Built-in secret names always block.** A file or directory matching the
built-in secret screen (listed under [explicit workspace
archives](#workspace-archives): `.env`, `.env.*`, `*.pem`, `*.key`, `id_rsa*`,
`id_ed25519*`, `id_ecdsa*`, `id_dsa*`, `*.p12`, `*.pfx`, `credentials*.json`,
...) is never resolved, published or not. With `allow`, the worktree proof
applies this screen to every descendant, whether or not a
`protect.name_patterns` or evidence name also matches (the archive screen
always does). A matching directory holding such a file is therefore never
resolved either. When such a file is published tracked content, it is also
reported as a leak to rotate and remove from the Git history:
`published_secrets` entries with the repository (origin URL without user
information, or the checkout path), the path inside it and the `HEAD`
commit. They appear on the worktree's Git state, on an archive inspection
(also alongside its refusal), on each `archive --categories` item, and in
the refusal text. The worktree proof keeps walking after a published secret
so that each one is reported (up to 32; up to 20 per archive inspection).

Loose files, scratch cleanup, session artifact batches and sensitive names
outside a Git checkout are not affected by the setting.

Each resolved match is recorded, never silent: the Git collector adds a
`worktree_published_name_match` evidence entry ("protected-name match on
published tracked file|directory ...") to the worktree, an archive inspection
lists them in `published_name_matches` (also on each `archive --categories`
item), and an archive binding appends them to its detail. At most 32
(worktree) or 20 (archive) are named; the rest are counted. The setting is
part of the policy digest, and quarantine, archiving and expiry recheck it
under the current policy.

```yaml
protect:
  # Owner decision: a protected name on tracked, unmodified content whose
  # commit is on a remote-tracking branch no longer blocks archiving.
  # Built-in secret names still block and are reported.
  published_name_matches: allow
```

## Directories no scan may enter

`protect.paths` stops every move and deletion, but scans still list and measure
what lies inside. `protect.never_enter` lists absolute directories that are
closed to scans as well. Each one is also a protected path. Janitor takes only
the directory's own metadata. A listed directory is recognised by its path, by
its real path when it is listed through a symlink, and by its identity, which
covers a bind mount. A parent cannot be moved, expired or pruned with the
directory inside, however either path is spelled. The listed paths are resolved
once, when the policy is loaded; one that does not exist yet is held where its
existing parents lead. A listed directory may not be or contain a discovery root.
`gitmoot.database`, Janitor's state and quarantine directories and archive
destinations may not lie in one, also not through a symlink.

- **Scans:** the metadata walk stops at it, a deep size of a parent becomes a
  lower bound, and a block estimate that would meet it is not made. A root that
  turns out to be one, for example through a symlink, is not listed.
- **Git:** not run in a checkout that contains one or from which Git would reach
  one: `.git`, a `gitdir:` pointer, the common directory, a link at any depth in
  its metadata or object store, a linked `.gitmodules`,
  borrowed objects, a path in the repository's configuration (`core.worktree`,
  includes), another worktree, or a submodule in its index. A configuration value
  with an escape and a split index are not interpreted and count as reaching one.
  So does metadata with links into more than 4096 other directories.
  That checkout stays protected as uninspected. Git runs without a home and, on
  Linux, never looks for a repository above the directory it is run in; on macOS
  an empty `.git` still leads it to the enclosing repository. Not
  recognised: an untracked checkout nested inside an open one whose own history
  lies in a listed directory; Git then reads that history's `HEAD` and
  `commondir`.
- **Services:** systemd units, cron files, PM2 dumps, configuration files and
  pipelines that lie in one, or are links into one, are not read; the report
  records each as unread. A reference that names a path in one is kept as
  written and not resolved. A comma after such a path in a Compose label
  separates two paths, unless the next part is not absolute; whether the comma
  belongs to a file name is not looked up there.
- **Cache trims:** `path` and `path_glob` may not overlap one. A trim that still
  meets one at run time is refused, in the emergency run too.
- **Archives, sessions and scratch:** a unit that is, contains or keeps its Git
  history in one is refused; session projects and artifacts in one are left out.
- **Dependents:** the search for links into a unit leaves these directories out,
  so a link that lies inside one is not seen.

```yaml
protect:
  never_enter:
    - /srv/state/case-files
```

## Exact evidence exports

`evidence_exports` is empty by default. Each rule names one completed, inactive,
owner-confirmed credential-free **regular export file**, not a directory,
checkout, raw session store or database. Existing protections remain blocking;
an export rule cannot release them. Unknown/live stores remain report-only.
Credential-free is an owner's declaration, not an automatic secret detector.

| Field | Contract |
| --- | --- |
| `name`, `class`, `path` | Unique name and canonical exact file inside an inventory root. Classes: `completed_report`, `review_evidence`, `session_export`, `evidence_export`. At most 64 rules. |
| `owner`, `approval`, `completed_at`, `credential_free` | Explicit owner/decision, verified completion timestamp and positive credential-free declaration. A file modified after completion is held. |
| `source_container`, `source_lifetime` | Exact containing directory and its disposal lifetime. Never infer these from an entire checkout or raw session tree. |
| `local_retention`, `local_expiry_enabled` | Defaults to `30d` from verified completion. Stricter `90d` or `permanent` retention is accepted; `permanent` forbids expiry. Local expiry is independently opt-in, and the normal quarantine grace period and deletion permissions still apply. |
| `max_bytes` | Per-file ceiling; omitted/zero defaults to 1 GiB. Positive overrides may not exceed 1 GiB; oversized exports remain retained. |
| `archive.directory`, `archive.owner`, `archive.approval`, `archive.lifetime` | An existing approved directory outside every export source container, with independent ownership/lifetime. Same-lifetime, cache/quarantine overlap, symlinks and ambiguous same-device mount aliases are refused. No storage is provisioned. |
| `archive.retention`, `archive.delete_enabled` | `permanent` and `false`. Archive deletion is unsupported, regardless of local expiry permission. |
| `archive.manifest`, `archive.manifest_sha256` | Exact immutable manifest path and hash returned by successful archival. Pin both in policy before local cleanup can become eligible. |

The archive directory must also have an independent `protect.paths` entry;
removing an export rule must not silently remove the archive's protection.
The manifest records owner/lifetime decisions, source and compressed hashes,
file metadata, allocation, and actual restore proof. Creation uses exclusive
descriptor-anchored files, checks available space, restores and verifies a
temporary copy, syncs the bundle and publishes without replacing anything.
Unsupported extended metadata, special permissions, multiple hard links,
incomplete archives and failed checks preserve the source.

Active processes/open descriptors, queued producer work and unknown producer
state hold the export. Mutation-time collection verifies source content and
archive integrity again. The binding persists in quarantine snapshots: removing
a rule, revoking expiry, changing the archive root or losing its payload cannot
turn the local copy into ordinary disposable data. Ancestor cleanup rules cannot
remove an export container wholesale.

`janitor archive` copies only; `local_freed_bytes` is therefore zero. Archive
allocation and shared-volume available-byte change are distinct observations,
not attributable cleanup credit. `same_filesystem_at_archive_creation` describes
the recorded creation topology, not an assertion about a later recovery host.
See [the archive workflow](recovery.md#verified-export-archives) before enabling
any local expiry.

## Workspace archives

`workspace_archives` and `workspace_archive_keep` are empty by default; with
neither configured Janitor behaves exactly as before (report/quarantine only).
A workspace archive is an **opt-in, copy-only** verified tar of one released
directory, written to any directory you already mounted (external disk, NAS,
SSHFS/NFS, rclone mount). No storage is provisioned or assumed. `janitor
archive --workspace NAME` never removes the source or an archive and reports
`local_freed_bytes: 0`. Local removal remains with the ordinary
quarantine/expiry workflow and is permitted only through
[local expiry](#workspace-archive-local-expiry), which binds it to a pinned
archive that exactly matches the local tree. Outputs are published without
ever replacing an existing name: by `renameat2(RENAME_NOREPLACE)`, or, where
the filesystem rejects that flag (SSHFS does), by a hard link that refuses an
existing name followed by removal of the staged file. A directory cannot be
hard-linked, so publishing one still needs no-replace rename: a restore
(`--restore-to`, `--restore-category-item`, `scratch restore`) into, or an
evidence export into, such a filesystem fails with `invalid argument` and
publishes nothing. Restore to a local destination and move the tree afterwards.

| Field | Contract |
| --- | --- |
| `name` | Unique; 1-128 letters, digits, `.`, `_` or `-`, starting with a letter or digit. Names the outputs `<name>.tar`, `<name>.manifest.json` and `<name>.bundle`. At most 64 rules. |
| `path` | Canonical absolute directory strictly inside an inventory root. Refused when it equals, contains or lies inside another rule's path, a `protect.paths` entry, a `report_only` root, a `workspace_archive_keep` path, or a raw runtime/credential store (`.git`, `.ssh`, `.gitmoot`, ...). |
| `owner`, `release` | The releasing owner and a reference to the release decision (for example a message ID). Both required. |
| `dependent_roots` | Optional canonical directories searched for external dependents. Empty means every inventory root. |
| `archive.directory` | Existing canonical directory outside every workspace archive source and evidence export container, not overlapping the quarantine, Gitmoot home, a cache rule or Janitor's state, and covered by an independent `protect.paths` entry. Every path component is opened without following symlinks. |
| `archive.expect_mount_source`, `archive.expect_fstype` | Optional `/proc/self/mountinfo` source and filesystem type of the destination mount. A mismatch, including an unmounted destination that shows the parent filesystem, refuses creation, verification and restore; nothing is ever written to a local fallback. |
| `local_retention`, `local_expiry_enabled` | `local_retention` defaults to `30d`, measured from the pinned manifest's `created_at`; stricter `90d` or `permanent` is accepted and `permanent` forbids expiry. `local_expiry_enabled` defaults to `false`; enabling it requires a pinned `archive.manifest`/`manifest_sha256` and the Git, process and service collectors. Neither field is part of the archive's rule hash, so enabling expiry never invalidates an existing archive. |
| `archive.manifest`, `archive.manifest_sha256` | Empty before creation. Pin the exact `<directory>/<name>.manifest.json` path and SHA-256 returned by a successful creation. |

`workspace_archive_keep` records an owner's KEEP decision: `path`, `owner` and
`reference` are all required. Any workspace archive at, inside or containing a
kept path is an unresolved KEEP/release conflict and the whole policy is
refused before any archive work. Only the custodian or an authorized
coordinator resolves it, by removing the keep record or the release.

Creation refuses, leaving the source and destination untouched, when:

- any name in the tree is secret-like: the built-in screen (`.env`, `.env.*`
  except `.env.example`/`.sample`/`.template`, `id_rsa*`, `id_ed25519*`,
  `id_ecdsa*`, `id_dsa*`, `.netrc`, `.pgpass`, `.npmrc`, `.pypirc`,
  `credentials*.json`, `service-account.json`, `token.json`, `*.pem`, `*.key`,
  `*.p12`, `*.pfx`, `*.ppk`, `*.kdbx`, `*.keystore`, `*.jks`; certifi's public
  `cacert.pem` is exempt) or any `protect.name_patterns` entry matches, except
  published tracked content (never a built-in secret name) under
  [`protect.published_name_matches: allow`](#published-tracked-protected-names);
- a process has its working directory, root, executable or an open descriptor
  inside the path, or a process cannot be inspected (`collectors.proc_root`);
- a gitdir file, `objects/info/alternates` file or symlink outside the path
  (searched to depth 6 on each search root's filesystem) resolves into it, a
  gitdir or alternates file there exceeds 64 KiB, or a search exceeds
  `limits.deep_size_max_entries`. Symlinks are followed as the kernel would,
  through chained links and symlinked directories; one that reaches the path at
  any step is a dependent, and one that loops, chains more than 40 links or
  cannot be examined also refuses. Archive category runs, and collections
  that bind category archives, instead walk the search roots once into a
  shared index of these pointers, bounded in total by
  `limits.dependent_index_max_entries` (default 20000000; exceeding it refuses
  every category item, never "no dependents", and the run ends with an error),
  and check each item against that index. A search root inside another one is
  walked once. The index is a snapshot from the start of the run: a pointer
  created after it is built is not seen by that run's archive or binding of
  the item. Live-process, Git, Gitmoot and service checks are still repeated
  immediately before each copy, quarantine move and expiry, and the next
  collection rebuilds the index;
- the tree crosses a mount, holds anything but directories, regular files and
  symlinks, carries extended attributes, exceeds `limits.deep_size_max_entries`
  members, borrows Git objects from outside via alternates, has a nested
  worktree whose history lives outside, or has a `.git` symlink anywhere
  (including the root) that does not resolve to a directory inside the tree;
- the destination mount differs from its expectation, or any output name
  already exists (an interrupted run's published names are never reused).

The tar is written with Go's `archive/tar` (PAX, numeric owners, nanosecond
modification times) into a private staging directory under the destination
while every byte written and every file read is hashed. The written file is
then read back: its SHA-256 must equal the stream SHA-256, its member list,
types, sizes, modes, owners, mtimes, link targets and per-file SHA-256 must
equal the local tree, and every source member must still have its recorded
identity, metadata and change time. A linked worktree (a root `.git` file,
never a symlink, pointing outside) additionally gets a `git bundle` of `HEAD`,
verified with `git bundle verify` and `git bundle list-heads`; the manifest
records the
worktree's admin entry and whether it is locked. Janitor does not lock or
otherwise modify the admin entry. Policy, live-process, dependent, mount and
source checks run again immediately before publication, which renames the
outputs without replacement, manifest last. See
[restoring a workspace archive](recovery.md#workspace-archives).

### Workspace archive local expiry

Local expiry mirrors [exact evidence exports](#exact-evidence-exports) and adds
no second deletion path: the ordinary plan, approval, quarantine, grace period
and `apply --expire` workflow removes the local copy, and only while the pinned
archive still stands in for it. Every entry at a rule's path, and a quarantined
copy mapped back to it, is held by a blocking `durable_evidence` protection
("released workspace remains retained") unless all of the following hold:

- `local_expiry_enabled: true`, no `workspace_archive_keep` record overlaps the
  path, the path is an ordinary directory and no other blocking protection,
  `protect.paths` or `protect.name_patterns` match applies;
- the pinned manifest's SHA-256 matches, it belongs to this rule, and the
  destination mount matches its expectation;
- the **current local tree equals the manifest member list exactly**: the same
  paths, types, sizes, modes, owners, nanosecond modification times and link
  targets, with no extra or missing member. Any local change made after
  archiving would be lost, so it holds the workspace;
- the creation-time refusals still pass against the local tree: secret-like
  names, extended attributes, mount crossings, unsupported types, outbound Git
  history, and live process references and external dependents of both the
  local tree and the rule's original path. A linked worktree's `HEAD` must
  still equal the bundled `HEAD`;
- `local_retention` has elapsed since the manifest's `created_at`.

Then the entry carries a `workspace_archive` binding (manifest, manifest
SHA-256, member count, member-list digest, creation time), which participates
in the entry fingerprint, and the `policy.workspace_archive:NAME` rule proposes
`quarantine` at the explicit tier. Otherwise it proposes `keep`. Safety
refusals, protected and canonical locations, Git dirty/unpublished state, live
references, `report_only` roots and KEEP records still win.

Inventory scans compare file sizes and modification times. Mutation-time
recollection, both before the quarantine move and immediately before expiry
deletes the quarantined copy, re-reads and re-hashes the whole archive, the
history bundle and every local file, and requires every per-file SHA-256 to
match. A binding that cannot be re-established (archive corrupted, missing or
unmounted, manifest re-pinned or unpinned, rule removed, file changed inside
the quarantined copy) changes the fingerprint and refuses the move or the
expiry; `janitor restore` remains available. While both the planned and the
fresh observation carry the same binding, a deep size that is a lower bound on
either side (an inventory scan shares one `limits.deep_size_max_entries`
budget per root, apart from caches with `max_bytes`, so an entry sized after
its siblings can be measured at zero entries) is not compared: the binding has just matched every member of the
local tree, which a lower bound cannot, so an unchanged tree past the scan's
budget is still moved and a changed one still refuses. Without a binding,
lower-bound sizes are compared as recorded. Ancestor directories of a
released workspace are protected so a broader rule cannot remove it wholesale.
Full verification of one workspace archive runs under its own budget,
`limits.archive_verify_timeout` (default `30m`, greater than zero and at most
`24h`), independent of `limits.command_timeout`: re-reading a large archive
over a network mount can take far longer than collecting does. It applies
where the whole archive is re-read: the revalidation immediately before a
quarantine move (the first full verification of a category archive's item)
and the observation immediately before expiry. Inventory scans, which do not
re-read archives, and the observation that records the quarantined copy
right after its move, which records its binding from the pinned manifest and
the local tree without re-reading the archive (expiry verifies it in full
again), stay within `limits.command_timeout`. The workspace archive
collector's own deadline is extended by the budget only for an observation
that verifies in full, and binds still start only within the command
timeout's binding budget.

A verification that stops on its own budget's deadline, with nothing found
wrong, is **deferred**, not refused: the item keeps its blocking protection
(`archive verification deferred: budget 30m0s exceeded`) and stays where it
is. Before a quarantine move nothing has moved,
so the prepared receipt is closed as `restored` ("left in place: …") and the
next cycle plans, verifies and moves the item again. Repeating the same
plan's apply retries it too, under a fresh cleanup id, while the other
actions of its batch are replayed from their own receipts. An expiry leaves
the copy `quarantined`, not `investigate`. Deferrals are listed under
`deferred` in the apply report and do not fail `apply` or the cycle. A
mismatch, an unreadable archive or any other error is refused exactly as
before, even when it arrives after the budget ran out, and a timeout of the
whole collection is still a collector failure. After expiry,
recover with
[`archive --workspace NAME --restore-to`](recovery.md#workspace-archives).

### Workspace archive categories

`workspace_archive_categories` is empty by default. Each entry is an
owner-approved category whose matching items Janitor archives itself, with the
same copy-only, verified `janitor archive --workspace` machinery. The manifest
pins are not written to this policy. Janitor records them as immutable receipts
in its state database. Every active receipt becomes a pinned workspace archive
rule with local expiry enabled, so the collectors, `plan`, `apply --quarantine`
and `apply --expire` treat it exactly like a pinned `workspace_archives` rule.
Binding is full before the quarantine move and before expiry.

| Field | Contract |
| --- | --- |
| `name` | Unique; 1-48 letters, digits, `_` or `-`. Item archives are named `<name>-<base>-<hash12>` (hash of path and run). |
| `kind` | `merged_worktrees` (linked Git worktree), `pushed_clones` (standalone non-bare checkout), `root_scratch` (no `.git` at the item root), `versioned_work` (see above), `omp_sessions`, `omp_session_artifacts` or `gitmoot_job_logs` (see [below](#omp-sessions-and-gitmoot-job-logs)). One category per kind and root. |
| `roots` | Exact configured inventory roots. A root may not be `report_only`, inside `protect.paths`, or inside a `workspace_archive_keep` path. Only depth-1 entries are candidates (for `omp_sessions`, depth-2 sessions; for `omp_session_artifacts`, files inside depth-2 session folders). |
| `idle` | Minimum age of the newest modification anywhere in the tree, measured by a bounded deep walk of that item alone (see below); for `omp_session_artifacts`, each file's own mtime. Use `Nd` or Go syntax. Defaults: `1d` for `versioned_work`, `14d` for `merged_worktrees`, `omp_sessions`, `omp_session_artifacts` and `gitmoot_job_logs`, `30d` otherwise. Shortest accepted: `1d` for `versioned_work`, `omp_sessions`, `omp_session_artifacts` and `gitmoot_job_logs`, `7d` for `merged_worktrees`, `14d` otherwise. |
| `archive.directory`, `expect_mount_source`, `expect_fstype` | Same approval rules as `workspace_archives` destinations. The directory must also be outside every inventory root. |
| `local_retention` | `none`, `30d` (default) or `90d`, measured from archive creation. `none` proposes quarantine as soon as the verified archive binds the local tree. The quarantine retention (`retention.archived`, or `retention.default` while it is unset) still applies before deletion, and deletion still re-binds the quarantined copy. |
| `max_items_per_cycle` | Default 20, at most 200. Extra candidates are `deferred`, oldest first; a refused item uses no place. For `omp_session_artifacts` it counts batches (session folders). |
| `max_bytes_per_item` | Default 10 GiB. Larger or unmeasured trees are refused. For `omp_session_artifacts` it bounds one batch: files beyond it wait for a later cycle, and a single larger file is refused. |
| `max_files_per_batch` | `omp_session_artifacts` only. Default 5000, at most 50000: the most files one session folder's batch archives in a cycle; the rest wait for a later cycle. |

Categories require the Git, process and service collectors. A candidate must
be a directory directly inside a category root. It is refused by any of these:

- dot-named entries, raw runtime/credential stores and KEEP records
- overlap with `protect.paths`, explicit `workspace_archives` or
  `evidence_exports` rules, cache rules, `report_only` roots, other inventory
  roots, the quarantine directory, Gitmoot's managed state or an archive
  directory
- any blocking safety-engine protection: live process, registered agent,
  Gitmoot job, service reference, Git state, sensitive name, unknown evidence
  or durable evidence
- for Git kinds: dirty files, stashes, a Git lock, unmeasured publication,
  commits that are not on a remote-tracking branch, degraded metadata, or
  ignored contents that are unproven
- an unknown or partial deep size or newest mtime, or a size above the bound.
  Category selection walks each candidate with its own
  `limits.deep_size_max_entries` and `limits.deep_size_max_depth` budget, so a
  large sibling cannot leave the rest of a root unmeasured; an item whose own
  walk reaches the bound stays partial and is refused. Dot-named entries are
  not walked. Inventory scans still share one deep-size budget per root,
  except that a cache with `max_bytes` always has its own.
- every archive-time refusal: secret-like names, mount crossings, external
  gitdir, alternates or symlink dependents, unsupported file types, and the
  destination mount expectations (dependents are checked against the run's
  shared dependent index, see above)

A recorded path that is unchanged since archiving reports `already_archived`:
its newest modification is no later than the newest one the archive recorded.
(File timestamps come from a coarse kernel clock, so they are compared with
the archived files' timestamps, never with the archive's creation time.)
A path that changed after archiving fails Bind, so it is retained. It is
archived again, under a new name, only after it is idle again. A receipt loses
its expiry authority while any of these hold:

- its category is removed, or its kind, root or archive directory changes
- the policy now refuses its path
- its newest stale-report reply is an unexpired `keep` (the same keep also
  stops a not-yet-archived item from being archived by its category, even if
  the item changed after the reply)
- the owner restored its quarantine with `janitor restore`, or restored the
  item from its archive (`archive --restore-category-item` or `archive
  --workspace <item name> --restore-to`); the archive restore records an
  immutable withdrawal before any file is written. Only a quarantine whose
  move was recorded counts as the owner's undo. A receipt that never moved
  (`janitor restore` of a refused quarantine, or one restored after its source
  was moved away and back) is not an undo: the item never left, so its archive
  keeps its expiry authority. A move interrupted before Janitor recorded it
  cannot be told apart from one that never happened, so restoring it does not
  withdraw expiry either; the archive stays verified, so a later quarantine
  loses nothing. A quarantined copy that expiry removed as
  `superseded_by_original`, because an original identical to it, or containing
  every file of it, was put back at its
  path ([recovery](recovery.md#expiry-and-irreversible-paths)), counts as the
  owner's undo too.

`janitor archive --categories` previews by default and writes nothing.
`--dry-run=false --confirm` creates the archives under the apply lock and
records a capacity activity per item. It re-reads the policy file before and
after each copy. `janitor cycle` runs the same step before its scan whenever
categories are configured, so `local_retention: none` items can be
auto-quarantined in that cycle. Item failures are reported in
`category_archives` and fail the cycle only after quarantine and expiry have
run. See [recovery](recovery.md#category-archive-items).

#### OMP sessions and Gitmoot job logs

Raw runtime stores (`.omp`, `.gitmoot`, `.claude`, `.codex`, credential
directories) are never category roots, with three owner-approved exceptions,
each for its own kind and its exact store only:

- `omp_sessions`: the root must be exactly a `.../.omp/agent/sessions`
  directory (not `.omp/agent`, `.omp/run/daemons` or anything else), with no
  other raw-state or credential component above it, and its inventory root
  needs `max_depth: 2`. A unit is one session, `<project>/<session>`: the
  session directory **and** its sibling transcript `<session>.jsonl`. Both are
  archived in one tar, bound together, quarantined together (the transcript
  follows the directory to `<receipt>/item.jsonl`), restored together and
  expired together; the transcript entry alone is never quarantined. A
  transcript whose session directory is gone is a unit by itself; it loses
  expiry authority once a directory with its stem exists again. Idle is the
  newest mtime across the directory tree and the transcript. An archived
  session counts as unchanged only while its transcript is still present (or
  still absent) with the size and mtime its archive recorded; a removed,
  added or replaced transcript makes it a new unit, archived again once idle.
- `gitmoot_job_logs`: the root must be exactly a `.../.gitmoot/logs/jobs`
  directory. A unit is each regular file directly inside it. Inside Gitmoot's
  home, such a log is exempt from the Gitmoot-home protection only; every
  other protection applies, and the plan keeps it unless an active category
  archive binds it. A Gitmoot ledger reference to the exact log path still
  keeps it.
- `omp_session_artifacts`: the root must be exactly a `.../.omp/agent/sessions`
  directory, as for `omp_sessions` (both kinds may share it). A unit is each
  regular file anywhere inside a session folder `<project>/<session>/...`,
  live sessions included; see [below](#omp-session-artifacts).

Every other kind still refuses these roots. Besides every refusal above, a
state-store unit is kept while any of these hold:

- any process holds a descriptor, cwd, root, executable or mapped file in the
  unit (for sessions, the directory tree or the transcript)
- for `omp_sessions`: any process's command line or environment mentions the
  session's path or its session id (the text after the last `_` of the
  session name). A herdr pane or session that runs an agent on that session
  carries one of these.
- for `omp_sessions`: `collectors.herdr` is set and a live herdr agent
  resumes the session (see [live herdr agent sessions](#live-herdr-agent-sessions))
- a `workspace_archive_keep` or `protect.paths` entry covers the unit or its
  transcript
- anything in it was written within `idle`

Live-use checks fail closed: a process whose descriptors, maps, command line
or environment cannot be read keeps every unit; an unreadable `/proc` refuses
the run. The checks run at selection, before and after the copy, and again at
the quarantine move and at expiry, for both the original and quarantined
paths. The category run observes the sessions root one project directory at a
time; a listing above `limits.max_dir_entries` refuses the run.

##### Live herdr agent sessions

Long-lived herdr seats resume old session files, so idle time and process
mentions alone do not prove a session is free (owner, 2026-11-18). With

```yaml
collectors:
  herdr:
    binary: /root/.local/bin/herdr
    session_roots: [/root/.omp/agent/sessions]
```

every collection that reaches into a session store, or observes a real
directory holding one, runs
`<binary> agent list --json` once: no shell, a minimal environment (`HOME`,
`PATH`, `XDG_CONFIG_HOME`, `XDG_RUNTIME_DIR`, `HERDR_SOCKET_PATH`), in its own
process group, within `limits.command_timeout` and a 4 MiB output bound. Each
agent whose `agent_session` has `kind: path` names a transcript; its value
must be absolute and clean (`dir/link/../x` names another file once cleaned
than the filesystem resolves, so an unclean value is malformed evidence).
An agent may also list `topic_sessions` (herdr with its `agent_topics`
capability): every topic transcript the agent keeps, usually beside its
`agent_session`. Each listed path is a live session exactly as the
`agent_session` is (same identity mapping, transcript and session folder,
and a `live_agent_session` reason naming the agent and saying it keeps the
topic); paths in no session store are ignored. Absent or `null` means no
topics. Anything else must be an array of at most 1000 entries, each a path
string or an object (herdr 0.9.5: `{path, topic_id, title,
created_unix_ms}`) whose `path` member is a path string; other members are
ignored. Each path must be absolute, clean and end in `.jsonl`. A session
or topic path must also decode losslessly, checked on the JSON string
before decoding: one with an invalid UTF-8 byte, an unpaired surrogate
escape (`\ud800` without a low surrogate after it, or a lone `\udc00`;
the decoder would turn either into U+FFFD) or a NUL is malformed. A U+FFFD
herdr sends, as UTF-8 or as `\ufffd`, and a surrogate pair are characters
of a valid file name. Every object in the answer (the document, its error
and result, each agent, its `agent_session`, each topic object) is read
member by member, key names compared exactly after decoding escapes: a
member name that appears twice (`"p\u0061th"` beside `"path"`, a second
`agent_session`, a duplicate `title`), or a case variant of a member the
guard reads (`"Value"`, `"AGENT_SESSION"`, `"Path"`, `"Code"`), is
malformed; unknown members are ignored. Any other value is malformed
evidence and herdr fails closed.

Paths are compared by identity, not spelling. Each session root resolves at
load to its store (all symlinks resolved); two `session_roots` naming one
store (or one inside another) are refused. A path lies in a store when its
directory, symlinks resolved, does; its own name is kept, since moving a
symlink never moves what it points to. This holds for every collection
root, entry and herdr session path, so an inventory root, a category root or
herdr reaching the store through any symlinked alias (at the store, above it
or at a project directory) is covered. A live session is protected as each
observed directory that holds it spells it, and an observed directory that
is the live session folder or lies inside it (a scan rooted there, the
revalidation of one file in it) is protected whole, though the transcript
beside the folder is outside it. Entries and the expiry check of an
original path meet the protection under whatever spelling they use. An
observed real directory that holds a session store (`/root/.omp` in a
shallow scan of `/root`, or the build directory a symlinked sessions root
resolves into) is protected too while a session in it is live, since moving
it moves every session inside; a directory holding only a symlink to the
store is not. Sessions of other machines and `kind: id` sessions (Claude)
name no file here and are ignored.

A referenced `<project>/<stem>.jsonl` protects its session unit: the
transcript and its session folder `<project>/<stem>` as a whole, as the
blocking protection `live_agent_session` naming the agent and its pane. It
refuses `omp_sessions` archiving, the quarantine move and expiry of the unit
and of its transcript (a refusal, not a failure). The category run asks
herdr again before each session's copy and before its archive is published;
a session that became live while it waited in the queue is refused, and
herdr failing there fails the item.
Quarantine and expiry ask herdr afresh in each item's revalidation. Expiry
also asks herdr by the receipt's recorded original path, since that pathname
is gone once quarantined and no collection observes it: a receipt whose
original lay in a session store, or was a real directory holding one, is
refused while a session under it is live and fails while herdr cannot
answer. A sessions root that is a symlink into a moved directory keeps its
identity: links are resolved component by component as the kernel does, a
relative target against the already resolved directory holding the link,
so a dangling link still names its store. A root that cannot be read that
way (`..` after an absent component, a link loop) has no known store, and
then every path needs herdr's answer. A herdr failure fails a category item,
rather than refusing it, exactly when the item needs herdr's answer: a
directory, a symlink, or anything in a session store. Restores
never replace an existing path (`RENAME_NOREPLACE`), so a session folder or
transcript an agent recreated meanwhile is never overwritten; such a restore
is refused and the unit stays in quarantine.

The boundary is the unit, not the files inside it (decided with this guard,
2026-11-18):
`omp_session_artifacts` keeps moving old single files out of a live seat's
session folder, under its own guards (open files, process use, per-file
`idle`, verified batches), as the earlier owner decision for exactly these
seats requires. It never selects the transcript itself, which lies beside
the folder, nor the folder as a whole, and with `collectors.herdr` it keeps
what the [herdr rule for session artifacts](#herdr-rule-for-session-artifacts)
keeps.

Every configured seat's working directory (`cwd` in `herdr agent list`,
whether live or hibernated and whether or not it has a session) also
protects that directory and every observed parent holding it as
`registered_agent` (`herdr_seat_directory`), including across symlinked
spellings; a `cwd` such as `/root` or `/` never blocks unrelated entries
below it. Every seat herdr lists protects its directory. Herdr still lists
archived seats, so those protect theirs too, which errs on the safe side;
only a seat that has left `herdr agent list` protects nothing.

Herdr configured but failing, timing out, printing more than the bound or
printing anything but a well-formed agent list (its error document, any `id`
other than `cli:agent:list`, a `result.type` other than `agent_list`, a null
or ill-typed agent record, a missing, null, non-string, empty, relative or
unclean `cwd`, an `agent_session` without a string kind and
value, an unclean session path) leaves every entry under the session roots
and every observed directory or symlink unknown (`collector_failure`): no
directory category item or `omp_sessions` unit is archived, moved or
expired, and the run reports a failure, not a refusal (`janitor cycle` exits
non-zero). Plain files outside the session roots, such as Gitmoot job logs,
need no answer and go on. Whenever `collectors.herdr` is configured, every
collection asks herdr, and category archive preflights ask herdr again before
copying and before publication. `binary` must be an absolute path; each `session_roots`
entry must be an exact `.../.omp/agent/sessions` store. Without
`collectors.herdr` nothing changes.

###### Herdr rule for session artifacts

With `collectors.herdr`, `omp_session_artifacts` asks herdr once per archive
run, and again for each batch at its move boundary (after the files are
hashed and `/proc` is scanned; a second `/proc` pass follows the answer,
right before the renames). It keeps a file
out of the batch (or in place at quarantine, while its eligible siblings
still move) when

- herdr lists that file itself (an `agent_session` or a `topic_sessions`
  path), at any depth, or
- the file is a topic transcript, a `*.jsonl` whose immediate parent
  directory `<dir>` is a session folder herdr lists the transcript of
  (`<dir>.jsonl`), at any depth (a nested session's topics included).

Its herdr scope is `session_roots` plus every `omp_session_artifacts` root,
so a file herdr lists under an artifact root that `session_roots` does not
name is still kept. When herdr does not answer (including an answer the
decoder rejects), a listed topic could be any `*.jsonl` the walk reaches, so
every `*.jsonl` at any depth inside any session folder stays (reported, not
a failure); every other file (logs and the rest) stays eligible under the
guards above. Without `collectors.herdr` none of this applies, and
quarantine makes no second `/proc` pass.

At quarantine both checks are best-effort samples, not a shared cutoff.
Herdr evidence is as of herdr's own snapshot, taken inside the query;
open-file evidence is as of each process's inspection during the final
`/proc` pass, which reads each process once and looks only for the batch's
files still to move. A listing herdr publishes after its snapshot, or a
file a process opens after that process was inspected, is not seen before
the rename. The order (hash, first `/proc` pass, herdr, final `/proc` pass,
rename) minimises that window but cannot close it without an exclusion
that herdr and the file openers would both have to honour. A file moved in
the window sits in quarantine, restorable with `janitor restore`, and in
the verified artifact batch archive (manifest and SHA-256 pinned by its
receipt), so expiry deleting the local copy still leaves the archive.

##### OMP session artifacts

`omp_session_artifacts` (owner, 2026-11-09) moves the old per-file artifacts
of session folders that live seats still write to, which `omp_sessions` (one
session is one unit) can never move: subagent transcripts, `__advisor*.jsonl`
and tool logs. OMP resumes a session from `<project>/<session>.jsonl` alone,
so archiving these files never breaks a resume. It does break the
`artifact://` and `agent://` links, Agent Hub views and HTML exports that
show them, until the file is restored.

Each file is its own unit. A file is selected when all of these hold:

- it is a single-link regular file strictly inside a session folder (a real
  directory `<project>/<session>` on the root's mount), at any depth.
  Symlinks (never followed), hard-linked files, FIFOs, sockets and devices,
  files with extended attributes, secret-like names and anything across a
  mount boundary are never units. The session's own `<project>/<session>.jsonl`
  lies beside its folder and is never one.
- its own mtime is at least `idle` old (the host uses 14d)
- no process holds it as an open descriptor, mapped file, executable, cwd or
  root. Unlike `omp_sessions`, a process whose command line or environment
  names the session does not keep its files: every live session is named so.
  The per-file open state and the file's own mtime are the guard.
- no `workspace_archive_keep` or `protect.paths` entry (or any other policy
  refusal above) covers it, and no name from the session folder down matches
  the built-in secret screen or `protect.name_patterns` (re-applied, from the
  current policy, before the batch is published, at quarantine and at expiry), and no raw-state or credential component (`.git`,
  `.ssh`, ...) lies between the session folder and the file
- it is not already archived unchanged: archived in a batch that has not been
  quarantined yet, or archived, moved and then restored (from quarantine or
  from the archive) with the size and mtime it was archived with
- `omp_sessions` does not archive its session folder whole in the same run
  (`would_archive`, `archived`, `deferred` or `already_archived` there)
- herdr does not keep it ([herdr rule for session artifacts](#herdr-rule-for-session-artifacts))

Every cycle archives, per session folder, one batch: one tar holding that
folder's selected files (at most `max_files_per_batch` files and
`max_bytes_per_item` bytes; the rest wait for a later cycle), whose members
are the files' paths relative to the root (`<project>/<session>/...`), and a
manifest with each file's identity, size, mtime, mode, owner and SHA-256.
`max_items_per_cycle` caps the batches, the longest idle first. The tar is
re-read and compared with the manifest before it is published, and the
batch, its files and the cleanup id its quarantine will use are recorded in
Janitor's state (`artifact_batches`). `janitor archive --categories` previews
each batch's file count and bytes and, per reason, how many files of the
folder it leaves out, with an example.

A batch is quarantined, after `local_retention`, by `janitor apply --quarantine
--artifacts` (the cycle runs it under `prevention.auto_quarantine`). Its whole
tar is verified first; a batch whose archive does not verify moves nothing.
Then each file must still be the archived file (inode, size, mtime, mode,
ownership and contents, with no extended attributes), not covered by policy
or by a current protected name (`protect.name_patterns` and the built-in
screen, on every name below the session folder), unused (a `/proc` pass
per batch), and, with `collectors.herdr`, not kept by herdr
([herdr rule for session artifacts](#herdr-rule-for-session-artifacts))
and still unused by a second `/proc` pass over the remaining files, since
the herdr query can block for up to `limits.command_timeout`.
Immediately before its rename, its full verified state
(ctime included) is compared again, so a write after the hash keeps it. Each moved file is
its own cleanup item and audit row under the batch's cleanup id. A file that
changed, was opened, was removed or became protected after archiving stays in
place and is reported; the rest of the batch still moves and the batch is
settled. A file kept this way is batched again once it is idle and unused. A batch waits while an `omp_sessions` archive of its session folder
has expiry authority: that quarantine moves the folder whole.

Expiry deletes a quarantined file only while its category still holds the
batch (same name, kind, root and archive directory), the category's current
`local_retention` has elapsed since the batch was archived, the batch tar
still verifies, the quarantined copy is still the archived file (identity,
size, mtime, mode, ownership and contents, with no extended attributes),
neither policy nor a current protected name covers the original path, and no
process uses the copy or the original path. The copy's verified state is
compared again after the process scan. Otherwise the item is investigated.

Live-use checks fail closed at selection, at quarantine and at expiry: an
unreadable `/proc`, or a process whose descriptors or maps cannot be read,
keeps every file, and the run reports a failure. A session folder that
cannot be walked completely, or holds more than
`limits.deep_size_max_entries` entries, is refused; a root or project listing
above `limits.max_dir_entries` refuses the category. Restore with `janitor
restore <cleanup-id> [original path ...]`; see
[recovery](recovery.md#category-archive-items).

### Stale-workspace report

`report` is off by default: on existing installs it changes nothing. When it is
enabled, `janitor report stale` lists depth-1 directories of `report.roots`
that have not changed for `report.idle` and are not in use. It groups them by
owning role. A host timer can send `janitor report stale --role <r> --format
text` once a week as a Gitmoot message to each role.

| Key | Contract |
| --- | --- |
| `report.enabled` | Default `false`. |
| `report.roots` | Configured inventory roots. With `release_action: archive` they follow the category root rules. |
| `report.idle` | Default `14d`, at least `1d`. Measured from the newest modification in the tree (bounded deep walk). |
| `report.coordinator_role` | Required when enabled. Receives the `unknown` owner group (items no ledger evidence or `owners` entry attributes) and is the only role that may reply for it. |
| `report.release_action` | `none` (default) records a release and lists it for the operator. `archive` makes the next cycle archive released items. |
| `report.archive`, `local_retention`, `max_items_per_cycle`, `max_bytes_per_item` | Used only with `archive`. They follow the same rules and defaults as a category. |

An entry is not listed while any of these hold: a live process, registered
agent, service, lock or live database uses it; nonterminal Gitmoot work names
it; it changed within `idle`; its newest mtime is unmeasured; or policy already
decides it (protect.paths, KEEP, explicit rules, caches, dot-named or
credential stores). An item that an active category receipt archived, and that
is unchanged since, is not listed either. Live-use evidence follows the same
rules as the quarantine and expiry rechecks. The filesystem, process and
service collectors must have run (skipped counts as incomplete). Gitmoot must
have run or found no Gitmoot home. Registered-agent evidence must have run when
agent sources are configured. Otherwise the report says the observation is
incomplete, no entry is suggested for archiving, and every release is
refused. A keep is still recorded when it is otherwise valid (current entry,
owner evidence available, replying role allowed): keeping removes nothing, so
it needs no not-in-use evidence.

Each entry shows its path, size (`deep`, `lower_bound` or `metadata`), Git
state (`merged`, `pushed`, `unpushed`, `dirty`, `not_git` or `unknown`), owner
and suggested action (`archive`, `keep` or `ask`). Owners come from Gitmoot's
ledger, `tasks.disposal_escalation_role` and `jobs.dispatched_by` for the exact
path, and, where the ledger names no role, from the longest covering
[`owners`](#decision-owners) entry. Anything else is in the `unknown` group,
addressed to the coordinator, and is always `ask`. It is never treated as
disposable. Gitmoot's
existing provenance guard still applies to ledger-referenced paths outside its
home, so these are suggested `ask`, and the archive step refuses them.

Replies are `janitor report release <path>... --role <r> [--note]` and
`janitor report keep <path>... --role <r> [--until YYYY-MM-DD] [--note]`. One
call checks every path against one fresh observation: each path must be a
current entry, and the role must be its owner, or the coordinator if the owner
is unknown. If any path is refused, the call records nothing. Otherwise every
path gets its own reply, in one transaction. The observation covers only the
replied entries. Their report roots are still listed and every sibling is
still lstat'd, so filesystem bounds and failures count as in the full report.
Every collector and rule also applies as it does for the full report. Only the
deep walk, Git inspection and owner lookup are limited to the replied entries.
A reply is therefore refused exactly when the full report would not offer that
path to that role. The reply output lists the observed entries and every
collector's report. Replies are
appended to the immutable `report_replies` table (schema 12). Each reply
snapshots the item's newest mtime, size and identity, and its owner
attribution. A keep suppresses the entry until `--until` or until the item or
its owner changes. A release is void once the item or its owner changes. The
snapshot is not a content hash. An edit that leaves the newest mtime, the size
and the device/inode unchanged (for example a same-size rewrite with a restored
mtime) is not detected. Git items are still re-checked for dirty, stashed and
unpublished work by the archive step, but a non-Git item has no such check. A
release still archives only through the verified, copy-only archive, so the
content that is archived is the content that can be restored. With `archive`,
the cycle's category step archives unchanged
released items as category `report-release`. It applies every category check,
oldest first, at most `max_items_per_cycle` per run. The archive pins then
follow the normal Bind → quarantine → expiry flow. Sizes are local bytes only;
free space on the archive mount is never counted as local headroom.

## Scratch cleanup

`scratch_cleanup` is empty by default, so existing installs change nothing.
Each entry names one scratch directory, such as `/tmp`, whose idle depth-1
entries Janitor removes. Entries that match no list are archived first.

| Field | Contract |
| --- | --- |
| `path` | Absolute directory other than `/`. It must not overlap another `scratch_cleanup` path, an inventory root (plan/quarantine already cleans it), the quarantine directory, Gitmoot's state, a workspace archive, a category archive directory or a cache rule. It must not lie inside `protect.paths` or a `workspace_archive_keep` path. |
| `idle` | Default `72h`, at least `24h`. Measured from the newest mtime of anything in the entry; `regenerable_idle` is measured the same way. ctime is not used, because `systemd-tmpfiles-clean` restores the times of everything it scans each day, which moves every ctime to that moment. ctime still anchors removal (see step 5 below). An mtime in the future counts as a change now. |
| `every` | Default `48h`, at least `24h`. `janitor cycle` runs the directory once this long has passed since its last recorded run. |
| `skip` | `filepath.Match` globs on the entry name. A match is never touched. |
| `regenerable` | Globs on the entry name. An idle, unused match is deleted without an archive. |
| `regenerable_shapes` | Default empty. Opt-in built-in recognizers for regenerable entries of one exact shape that the screens below would otherwise keep forever. Requires `regenerable` patterns; each shape may be listed once. See [regenerable shapes](#regenerable-shapes). |
| `archive.directory`, `expect_mount_source`, `expect_fstype` | Every other idle, unused entry is archived here before deletion. The same approval rules apply as for `workspace_archives` destinations: covered by an independent `protect.paths` rule, outside every inventory root and scratch directory, and the mount expectations are checked before writing. |
| `max_bytes_per_run` | Default `0` (no bound). The total local bytes one run may remove. Entries are selected largest first (ties: longest idle, then name), so a bounded run frees the most it can and a large entry never waits behind many small ones; entries past the bound are `deferred` to the next run. |
| `max_archive_entries_per_run` | Default `50000`, at least `1`. The entries one run may archive into its single tar; further non-regenerable entries are `deferred` to the next run. Regenerable entries are not archived and not counted. The archive manifest's 128 MiB size bound also defers entries, before any archive is written. |
| `max_entries` | Default `100000`, at least `1`. Bounds the depth-1 listing of this directory, independently of `limits.max_dir_entries` (which bounds inventory scans). A directory with more entries refuses the whole run before anything is touched; a partial listing is never cleaned. Only the names are held for every entry. Each entry is observed and then released, and member lists are kept only for the entries this run removes. The run report lists up to 1000 entries of any status; every entry is still counted by status, and those left out of the list are also counted under `unlisted`. Its `archive.entries` likewise lists at most 1000 names, and `archive.entry_count` counts them all. A preview counts `would_archive`, `would_delete` and `would_free_bytes`; an acting run counts what it did. |

Scratch cleanup requires the process collector. An entry is kept, neither
archived nor deleted, while any of these hold:

- a process uses it: cwd, root, executable, an open descriptor or a mapped
  file inside it. If any process cannot be inspected, the whole run stops
  before touching anything.
- it overlaps `protect.paths` or a `workspace_archive_keep` path
- a sensitive name appears anywhere inside it, file or directory. Sensitive
  names come only from the built-in secret screen and `protect.name_patterns`.
  Both match case-insensitively; `protect.name_patterns` use `filepath.Match`
  syntax. A pattern matches if it matches the name as written or both
  lowercased, so case-significant classes such as `[^a-z]*` still
  protect. This is the same screen workspace archives use, and it applies to
  regenerable entries too.
- it is, or contains, a socket, fifo or device, a mount crossing, extended
  attributes, or Git history outside it. An entry that is exactly an enabled
  [regenerable shape](#regenerable-shapes) is the only exception to this and
  the sensitive-name screen.
- anything in it was modified (mtime) within `idle`, or has an mtime in the
  future, or its mtime or anything else about it cannot be read. An mtime
  or ctime past 2262 or before 1677 cannot be represented and counts as
  unreadable.

`janitor scratch` previews by default. `--dry-run=false --confirm` acts under
the apply lock:

1. Every entry to archive goes into one tar per run,
   `<archive.directory>/scratch-<run>.tar`. Its manifest
   (`scratch-<run>.manifest.json`) records every member's metadata and every
   file's SHA-256. The whole tar is read back and compared before it is
   published. Publishing never replaces an existing file, including on sshfs,
   which lacks no-replace rename. The policy file is re-read before and after
   the copy.
2. The published archive is read back again, from the archive directory
   alone. Any mismatch deletes nothing at all, regenerable entries included.
3. An immutable run receipt is recorded, with the manifest path, its SHA-256
   and the number of archived entries. The pinned manifest, not the receipt,
   names the entries, so the receipt's size does not limit how many one run
   archives. Before this is recorded, the run checks that the verified
   manifest names exactly the entries selected for archiving.
4. Immediately before deletion the policy file is loaded again, for every
   run, including runs with only regenerable entries. Each selected entry is
   kept if the fresh policy now protects it (`protect.paths`,
   `workspace_archive_keep`), skips it, no longer classifies an unarchived
   entry as regenerable, or finds a sensitive name in it.
5. Each entry is checked again just before deletion: still unused, every
   member unchanged since it was observed (ctime included), still idle. It
   is then removed without following symlinks or crossing filesystems, and
   only while it still has the observed device, inode and ctime. An entry
   whose ctime moved during the run, even by `systemd-tmpfiles-clean`, is
   kept until a later run. An immutable receipt records the entry, its run,
   its archive (if any) and its size.

The receipts are in the `scratch_runs` and `scratch_deletions` tables
(schema 13). Reported sizes are local bytes. Free space on the archive mount is
never counted as local headroom. To restore an entry, see
[recovery](recovery.md#scratch-cleanup).

### Regenerable shapes

`regenerable_shapes` names built-in recognizers. A recognizer only looks at
an entry whose name matches `regenerable`. It accepts only the exact shape
described below. Any deviation, such as an extra or missing member, another
type, a different symlink target, a mount crossing or an extended attribute,
means the entry is observed and screened as if no shape were enabled, so
it is kept for the same reasons as before.

For an entry that matches exactly, two screens are waived: the
sensitive-name screen for the shape's fixed member names, and the refusal of
its socket. The entry's own name is still screened. Everything else still
applies: `protect.paths` and KEEP, `skip`, the process check (cwd, open
descriptor, mapping), `regenerable_idle` by newest mtime, the policy reload,
unchanged and in-use checks just before deletion, and removal anchored to the
observed device, inode and ctime. A shape entry is deleted without an archive
and never archived.

| Shape | Exact shape |
| --- | --- |
| `chrome_singleton_lock` | A directory holding exactly two entries: `SingletonCookie`, a symlink whose target is a decimal number of at most 20 digits, and `SingletonSocket`, a Unix socket. Chrome leaves one of these process locks (`com.google.Chrome.XXXXXX`) in the temp directory per process. Without the shape, the socket alone keeps it forever, and a `*cookie*` or `*socket*` name pattern would too. The entry is also kept while `SingletonSocket` is listening. Janitor asks the kernel's `sock_diag` interface (what `ss -xl` reads) which files the listening Unix sockets are bound to and compares the inode of `SingletonSocket`, so the listener is found however its bind path was spelled: relative, through `.`, `..`, `//` or a symlink, a hard link, or renamed since. `/proc/net/unix` cannot be used for this: it prints the bind path as written, and its `Inode` column is the socket's inode, not the file's. `sock_diag` reports only the low 32 bits of the file inode and no comparable device, so a file elsewhere that shares them also counts as listening; that can only keep an entry. If the listening sockets cannot be read, every shape entry is kept. Only listeners in Janitor's own network namespace are visible. |

```yaml
scratch_cleanup:
  - path: /tmp
    regenerable: ["com.google.Chrome.*"]
    regenerable_idle: 2h
    regenerable_shapes: [chrome_singleton_lock]
```
