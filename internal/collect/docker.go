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
	"time"

	"github.com/gitmoot/workspace-janitor/internal/core"
)

const (
	// maxDockerResponseBytes bounds the Docker Engine container listing.
	maxDockerResponseBytes = 32 << 20
	// dockerRequestTimeout bounds the listing when no command timeout is
	// configured.
	dockerRequestTimeout = 10 * time.Second
)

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
// The Docker Engine API is asked once, read-only, over its unix socket. A
// missing socket means the host has no Docker; any other failure leaves this
// source unknown, which refuses removals.
func gatherDocker(ctx context.Context, opts *Options, report *core.CollectorReport) []Reference {
	socket := opts.ServiceSources.DockerSocket
	if socket == "" {
		return nil
	}
	timeout := opts.Limits.CommandTimeout
	if timeout <= 0 {
		timeout = dockerRequestTimeout
	}
	containers, err := listDockerContainers(ctx, socket, timeout)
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
		add := func(path, signal, label string) {
			path = strings.TrimSpace(path)
			if !filepath.IsAbs(path) {
				return
			}
			path = filepath.Clean(path)
			if path == "/" {
				return
			}
			refs = append(refs, Reference{
				Path:       path,
				Source:     core.SourceService,
				Protection: core.ProtectServiceReference,
				Signal:     signal,
				Detail:     fmt.Sprintf("docker container %s (%s) %s", name, state, label),
			})
		}
		add(container.Labels[composeWorkingDirLabel], "docker_compose_working_dir", "compose working_dir")
		for _, file := range strings.Split(container.Labels[composeConfigFilesLabel], ",") {
			add(file, "docker_compose_file", "compose config file")
		}
		for _, file := range strings.Split(container.Labels[composeEnvFileLabel], ",") {
			add(file, "docker_compose_env_file", "compose environment file")
		}
		for _, mount := range container.Mounts {
			if mount.Type == "bind" {
				add(mount.Source, "docker_bind_mount", "bind mount")
			}
		}
	}
	return refs
}

// listDockerContainers asks the Docker Engine at socket for every container,
// running or not, within timeout and maxDockerResponseBytes. A missing socket
// returns an error matching fs.ErrNotExist.
func listDockerContainers(ctx context.Context, socket string, timeout time.Duration) ([]dockerContainer, error) {
	if _, err := os.Stat(socket); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var dialer net.Dialer
			return dialer.DialContext(ctx, "unix", socket)
		},
		DisableKeepAlives: true,
	}}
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
	return containers, nil
}
