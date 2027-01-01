package collect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/gitmoot/workspace-janitor/internal/config"
	"github.com/gitmoot/workspace-janitor/internal/core"
	"github.com/gitmoot/workspace-janitor/internal/noentry"
)

// maxDockerResponseBytes bounds the Docker Engine container listing.
const maxDockerResponseBytes = 32 << 20

// Compose labels Docker Compose sets on every container of a project.
const (
	composeWorkingDirLabel  = "com.docker.compose.project.working_dir"
	composeConfigFilesLabel = "com.docker.compose.project.config_files"
	composeEnvFileLabel     = "com.docker.compose.project.environment_file"
)

// dockerContainer is the part of one GET /containers/json entry the
// collector reads.
type dockerContainer struct {
	ID     string            `json:"Id"`
	Names  []string          `json:"Names"`
	State  string            `json:"State"`
	Labels map[string]string `json:"Labels"`
	Mounts []struct {
		Type   string `json:"Type"`
		Source string `json:"Source"`
	} `json:"Mounts"`
}

// gatherDocker reports, for every Docker container whatever its state, its
// compose project directory, compose files and environment files, and the
// source of each bind mount. A container's processes run with their cwd and
// root inside the container, so the process collector never sees these host
// paths (live 2026-12-03: /root/martian-admin, the compose directory of the
// running martian_admin_db, was reported idle and not in use). A stopped
// container counts too: its project is restarted from that directory.
//
// A bind mount makes everything under its source visible in the container,
// so it protects that subtree; a bind of / protects every entry. Paths are
// kept exactly as Docker reports them (only cleaned) and, when a symlink
// leads elsewhere, protected as resolved as well: a dangling symlink is
// followed to where it points (config.ResolvePath). Entries are matched by
// spelling, so a path that lies under the real location of a root spelled
// through a symlink (an inventory, observed or scanned root) is protected
// as spelled under that root too.
//
// The Docker Engine API is asked once, read-only, over its unix socket,
// within the collector's deadline. A missing socket means the host has no
// Docker; any other failure, an ambiguous Compose label, a path whose
// symlinks cannot be resolved or a root that cannot be resolved leaves this
// source unknown, which refuses removals.
func gatherDocker(ctx context.Context, opts *Options, report *core.CollectorReport) []Reference {
	socket := opts.ServiceSources.DockerSocket
	if socket == "" {
		return nil
	}
	containers, err := listDockerContainers(ctx, socket)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			report.Detail = appendDetail(report.Detail, "no Docker socket at "+socket)
			return nil
		}
		noteUnreadable(report, fmt.Sprintf("could not list Docker containers through %s: %v", socket, err))
		return nil
	}
	var refs []Reference
	var aliases []rootAlias
	aliasesResolved := false
	for _, container := range containers {
		report.Visited++
		name := container.ID
		if len(container.Names) > 0 {
			name = strings.TrimPrefix(container.Names[0], "/")
		}
		state := container.State
		if state == "" {
			state = "unknown state"
		}
		add := func(path, signal, label string, subtree bool) {
			if !filepath.IsAbs(path) {
				return
			}
			path = filepath.Clean(path)
			detail := fmt.Sprintf("docker container %s (%s) %s", name, state, label)
			emitted := map[string]bool{}
			emit := func(at, detail string) {
				emitted[at] = true
				refs = append(refs, Reference{Path: at, Source: core.SourceService, Protection: core.ProtectServiceReference,
					Signal: signal, Detail: detail, Subtree: subtree})
			}
			emit(path, detail)
			resolved, ok := path, true
			if !opts.noEntry.Leads(path) {
				resolved, ok = config.ResolvePath(path)
			}
			if !ok {
				noteUnreadable(report, fmt.Sprintf("could not resolve the %s %q of docker container %s", label, path, name))
				return
			}
			sources := []string{path}
			if resolved != path {
				sources = append(sources, resolved)
				emit(resolved, detail+" through "+path)
			}
			if !aliasesResolved {
				aliases, aliasesResolved = dockerRootAliases(opts, report), true
			}
			for _, alias := range aliases {
				for _, real := range sources {
					if at, ok := alias.respell(real, subtree); ok && !emitted[at] {
						emit(at, fmt.Sprintf("%s through %s (root %s resolves to %s)", detail, path, alias.root, alias.resolved))
					}
				}
			}
		}
		add(container.Labels[composeWorkingDirLabel], "docker_compose_working_dir", "compose working_dir", false)
		for _, list := range []struct{ label, signal, what string }{
			{composeConfigFilesLabel, "docker_compose_file", "compose config file"},
			{composeEnvFileLabel, "docker_compose_env_file", "compose environment file"},
		} {
			paths, err := composePaths(container.Labels[list.label], opts.noEntry)
			if err != nil {
				noteUnreadable(report, fmt.Sprintf("could not read label %s of docker container %s: %v", list.label, name, err))
			}
			for _, path := range paths {
				add(path, list.signal, list.what, false)
			}
		}
		for _, mount := range container.Mounts {
			if mount.Type == "bind" {
				add(mount.Source, "docker_bind_mount", "bind mount", true)
			}
		}
	}
	return refs
}

// composePaths splits a Compose list label (config_files, environment_file)
// into its paths. Compose joins them with unescaped commas, and a comma may
// also be part of a path:
//
//   - a fragment that is not absolute cannot begin a path, so it continues
//     the previous one ("/work/config,blue/compose.yml" is one path);
//   - an absolute fragment begins a new path; the split is certain only
//     when commaSplitCertain says the previous path followed by a comma
//     cannot continue it.
//
// A label whose first fragment is not absolute returns no paths and an
// error. Otherwise the paths of the split reading are returned, and an
// error too when a split is not certain: the caller references them but
// the evidence is incomplete. Each fragment costs at most one check.
func composePaths(label string, noEntry noentry.Guard) ([]string, error) {
	if label == "" {
		return nil, nil
	}
	fragments := strings.Split(label, ",")
	if !filepath.IsAbs(fragments[0]) {
		return nil, fmt.Errorf("%q does not begin with an absolute path", label)
	}
	paths := []string{fragments[0]}
	var ambiguous error
	for _, fragment := range fragments[1:] {
		last := len(paths) - 1
		if !filepath.IsAbs(fragment) {
			paths[last] += "," + fragment
			continue
		}
		if ambiguous == nil {
			if err := commaSplitCertain(paths[last], noEntry); err != nil {
				ambiguous = fmt.Errorf("%q is ambiguous before %q: %w", label, fragment, err)
			}
		}
		paths = append(paths, fragment)
	}
	return paths, ambiguous
}

// commaSplitCertain returns nil when prev followed by a comma certainly
// names nothing, so no path of a Compose list label continues through it.
// The directory holding that entry is resolved like any other path
// (config.ResolvePath: a dangling symlink is followed to its target, a
// missing directory is kept as spelled), and the entry is read there with
// Lstat: no such entry (ENOENT, ENOTDIR, ENAMETOOLONG) is certain. Anything
// else (a directory that cannot be resolved, an entry that exists as
// anything at all, any other error) is returned as the reason the split is
// not certain.
//
// A directory closed to scans is not looked into. The other reading then
// names an entry inside it, where nothing is moved or deleted, so the split
// paths are all that needs a reference. As everywhere, a link inside a
// closed directory is not seen.
func commaSplitCertain(prev string, noEntry noentry.Guard) error {
	entry := prev + ","
	if noEntry.Leads(filepath.Dir(entry)) {
		return nil
	}
	parent, ok := config.ResolvePath(filepath.Dir(entry))
	if !ok {
		return fmt.Errorf("the directory holding %q cannot be resolved", entry)
	}
	at := filepath.Join(parent, filepath.Base(entry))
	_, err := os.Lstat(at)
	switch {
	case err == nil:
		return fmt.Errorf("%q exists", at)
	case !errors.Is(err, syscall.ENOENT) && !errors.Is(err, syscall.ENOTDIR) && !errors.Is(err, syscall.ENAMETOOLONG):
		return err
	}
	return nil
}

// rootAlias is a root spelled through a symlink: entries under it are
// spelled under root, though they live under resolved.
type rootAlias struct{ root, resolved string }

// dockerRootAliases resolves every root entries are observed through
// (observedRoots) and returns those whose spelling differs from their real
// path. A root that cannot be resolved is noted unreadable: a Docker path
// under its real location could not be matched with the entries spelled
// under it.
func dockerRootAliases(opts *Options, report *core.CollectorReport) []rootAlias {
	var aliases []rootAlias
	seen := map[string]bool{}
	for _, root := range observedRoots(opts) {
		root = filepath.Clean(root)
		if seen[root] {
			continue
		}
		seen[root] = true
		resolved, ok := config.ResolvePath(root)
		if !ok {
			noteUnreadable(report, fmt.Sprintf("could not resolve root %s to match Docker paths with the entries under it", root))
			continue
		}
		if resolved != root {
			aliases = append(aliases, rootAlias{root: root, resolved: resolved})
		}
	}
	return aliases
}

// respell spells path, as reached through the root's real path, under the
// root's own spelling. A subtree reference on an ancestor of the root's
// real path covers the whole root.
func (a rootAlias) respell(path string, subtree bool) (string, bool) {
	if core.PathWithin(path, a.resolved) {
		rel, err := filepath.Rel(a.resolved, path)
		if err != nil {
			return "", false
		}
		return filepath.Join(a.root, rel), true
	}
	if subtree && core.PathWithin(a.resolved, path) {
		return a.root, true
	}
	return "", false
}

// listDockerContainers asks the Docker Engine at socket for every container,
// running or not, within ctx and maxDockerResponseBytes. A missing socket
// returns an error matching fs.ErrNotExist.
func listDockerContainers(ctx context.Context, socket string) ([]dockerContainer, error) {
	var containers []dockerContainer
	if err := dockerGet(ctx, socket, "/containers/json?all=1", "container listing", &containers); err != nil {
		return nil, err
	}
	// JSON null decodes into a nil slice without error; [] decodes into an
	// empty, non-nil one.
	if containers == nil {
		return nil, errors.New("the container listing is not a JSON array")
	}
	return containers, nil
}

// dockerGet decodes the Docker Engine's answer to GET path at socket into
// out, within ctx and maxDockerResponseBytes. Only the first answer counts:
// a redirect is not followed, and anything but 200 with valid JSON fails.
// A missing socket returns an error matching fs.ErrNotExist.
func dockerGet(ctx context.Context, socket, path, what string, out any) error {
	if _, err := os.Stat(socket); err != nil {
		return err
	}
	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var dialer net.Dialer
				return dialer.DialContext(ctx, "unix", socket)
			},
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+path, nil)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("docker answered %s", response.Status)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxDockerResponseBytes+1))
	if err != nil {
		return err
	}
	if len(body) > maxDockerResponseBytes {
		return fmt.Errorf("the %s exceeds the %d byte bound", what, maxDockerResponseBytes)
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("could not parse the %s: %w", what, err)
	}
	return nil
}
