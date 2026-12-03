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

	"github.com/gitmoot/workspace-janitor/internal/core"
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
// so it protects that subtree. Paths are kept exactly as Docker reports
// them (only cleaned) and, when a symlink leads elsewhere, protected as
// resolved as well.
//
// The Docker Engine API is asked once, read-only, over its unix socket,
// within the collector's deadline. A missing socket means the host has no
// Docker; any other failure, an ambiguous Compose label or a path whose
// symlinks cannot be resolved leaves this source unknown, which refuses
// removals.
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
			if path == "/" {
				return
			}
			detail := fmt.Sprintf("docker container %s (%s) %s", name, state, label)
			refs = append(refs, Reference{Path: path, Source: core.SourceService, Protection: core.ProtectServiceReference,
				Signal: signal, Detail: detail, Subtree: subtree})
			resolved, err := resolveExisting(path)
			if err != nil {
				noteUnreadable(report, fmt.Sprintf("could not resolve the %s %q of docker container %s: %v", label, path, name, err))
				return
			}
			if resolved != path && resolved != "/" {
				refs = append(refs, Reference{Path: resolved, Source: core.SourceService, Protection: core.ProtectServiceReference,
					Signal: signal, Detail: detail + " through " + path, Subtree: subtree})
			}
		}
		add(container.Labels[composeWorkingDirLabel], "docker_compose_working_dir", "compose working_dir", false)
		for _, list := range []struct{ label, signal, what string }{
			{composeConfigFilesLabel, "docker_compose_file", "compose config file"},
			{composeEnvFileLabel, "docker_compose_env_file", "compose environment file"},
		} {
			paths, err := composePaths(container.Labels[list.label])
			if err != nil {
				noteUnreadable(report, fmt.Sprintf("could not read label %s of docker container %s: %v", list.label, name, err))
				continue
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
//   - an absolute fragment begins a new path, unless the previous path
//     followed by a comma exists on disk: then the fragment could continue
//     it as well (a directory "a," holding the rest) and the label is
//     ambiguous;
//   - a label whose first fragment is not absolute cannot be resolved.
//
// An ambiguous or unresolvable label is an error, never a partial list.
func composePaths(label string) ([]string, error) {
	if label == "" {
		return nil, nil
	}
	fragments := strings.Split(label, ",")
	if !filepath.IsAbs(fragments[0]) {
		return nil, fmt.Errorf("%q does not begin with an absolute path", label)
	}
	paths := []string{fragments[0]}
	for _, fragment := range fragments[1:] {
		last := &paths[len(paths)-1]
		if !filepath.IsAbs(fragment) {
			*last += "," + fragment
			continue
		}
		switch _, err := os.Lstat(*last + ","); {
		case err == nil:
			return nil, fmt.Errorf("%q is ambiguous: %q exists, so %q may continue it", label, *last+",", fragment)
		case !errors.Is(err, fs.ErrNotExist):
			return nil, fmt.Errorf("%q: %w", label, err)
		}
		paths = append(paths, fragment)
	}
	return paths, nil
}

// listDockerContainers asks the Docker Engine at socket for every container,
// running or not, within ctx and maxDockerResponseBytes. Only the first
// answer counts: a redirect is not followed, and anything but 200 with a
// JSON array fails. A missing socket returns an error matching
// fs.ErrNotExist.
func listDockerContainers(ctx context.Context, socket string) ([]dockerContainer, error) {
	if _, err := os.Stat(socket); err != nil {
		return nil, err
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
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/containers/json?all=1", nil)
	if err != nil {
		return nil, err
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("docker answered %s", response.Status)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxDockerResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxDockerResponseBytes {
		return nil, fmt.Errorf("the container listing exceeds the %d byte bound", maxDockerResponseBytes)
	}
	var containers []dockerContainer
	if err := json.Unmarshal(body, &containers); err != nil {
		return nil, fmt.Errorf("could not parse the container listing: %w", err)
	}
	// JSON null decodes into a nil slice without error; [] decodes into an
	// empty, non-nil one.
	if containers == nil {
		return nil, errors.New("the container listing is not a JSON array")
	}
	return containers, nil
}
