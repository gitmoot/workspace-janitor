package collect

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gitmoot/workspace-janitor/internal/core"
)

// fakeDockerSocket serves handler as the Docker Engine API on a unix socket
// and returns the socket path. The directory is short so the path stays
// within the unix socket length limit.
func fakeDockerSocket(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "docker")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "docker.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	_ = server.Listener.Close()
	server.Listener = listener
	server.Start()
	t.Cleanup(server.Close)
	return socket
}

func dockerOptions(socket string) *Options {
	return &Options{Services: true, Limits: Limits{CommandTimeout: 10 * time.Second},
		ServiceSources: ServiceSources{DockerSocket: socket}}
}

func TestDockerContainersAreServiceReferences(t *testing.T) {
	var mu sync.Mutex
	var asked []string
	socket := fakeDockerSocket(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked = append(asked, r.Method+" "+r.URL.RequestURI())
		mu.Unlock()
		_, _ = w.Write([]byte(`[
 {"Id": "aaaa", "Names": ["/martian_admin_db"], "State": "running",
  "Labels": {"com.docker.compose.project.working_dir": "/srv/martian-admin/",
             "com.docker.compose.project.config_files": "/srv/martian-admin/compose.yml,/srv/shared/compose.override.yml",
             "com.docker.compose.project.environment_file": "/srv/martian-admin/.env"},
  "Mounts": [{"Type": "bind", "Source": "/srv/data/db"}, {"Type": "volume", "Source": "/var/lib/docker/volumes/x/_data"}]},
 {"Id": "bbbb", "Names": ["/martian_admin_web"], "State": "exited",
  "Labels": {"com.docker.compose.project.working_dir": "/srv/releases/6871c29",
             "com.docker.compose.project.config_files": "compose.yml"},
  "Mounts": [{"Type": "bind", "Source": "/"}]},
 {"Id": "cccc", "Names": ["/plain"], "State": "created", "Labels": {}, "Mounts": [{"Type": "bind", "Source": "/srv/plain"}]}
]`))
	})
	refs, report := gatherServiceReferences(context.Background(), dockerOptions(socket))
	if report.Status != core.CollectorRan || report.Unknowns != 0 {
		t.Fatalf("report = %+v", report)
	}
	if report.Visited != 3 {
		t.Fatalf("visited = %d, want every container counted", report.Visited)
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(asked, []string{"GET /containers/json?all=1"}) {
		t.Fatalf("requests = %v", asked)
	}
	got := map[string]Reference{}
	for _, ref := range refs {
		if ref.Source != core.SourceService || ref.Protection != core.ProtectServiceReference {
			t.Errorf("reference %+v is not a blocking service reference", ref)
		}
		got[ref.Path] = ref
	}
	for path, want := range map[string]struct{ signal, detail string }{
		"/srv/martian-admin":               {"docker_compose_working_dir", "docker container martian_admin_db (running) compose working_dir"},
		"/srv/martian-admin/compose.yml":   {"docker_compose_file", "docker container martian_admin_db (running) compose config file"},
		"/srv/shared/compose.override.yml": {"docker_compose_file", "docker container martian_admin_db (running) compose config file"},
		"/srv/martian-admin/.env":          {"docker_compose_env_file", "docker container martian_admin_db (running) compose environment file"},
		"/srv/data/db":                     {"docker_bind_mount", "docker container martian_admin_db (running) bind mount"},
		"/srv/releases/6871c29":            {"docker_compose_working_dir", "docker container martian_admin_web (exited) compose working_dir"},
		"/srv/plain":                       {"docker_bind_mount", "docker container plain (created) bind mount"},
	} {
		ref, ok := got[path]
		if !ok {
			t.Errorf("%s not referenced: %+v", path, refs)
			continue
		}
		if ref.Signal != want.signal || ref.Detail != want.detail {
			t.Errorf("%s = %s %q, want %s %q", path, ref.Signal, ref.Detail, want.signal, want.detail)
		}
	}
	if len(got) != 7 {
		t.Errorf("unexpected references (volume, relative or root paths must be skipped): %+v", refs)
	}
}

func TestDockerMissingSocketMeansNoDocker(t *testing.T) {
	refs, report := gatherServiceReferences(context.Background(), dockerOptions(filepath.Join(t.TempDir(), "docker.sock")))
	if report.Status != core.CollectorRan || report.Unknowns != 0 || len(refs) != 0 {
		t.Fatalf("missing socket: refs=%+v report=%+v", refs, report)
	}
	if !strings.Contains(report.Detail, "no Docker socket") {
		t.Errorf("detail = %q", report.Detail)
	}
}

func TestDockerUnreadableIsUnknown(t *testing.T) {
	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
		want    string
	}{
		{"server error", func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "boom", http.StatusInternalServerError)
		}, "500"},
		{"bad json", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`[{"Id": `))
		}, "could not parse"},
		{"oversize", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`[`))
			_, _ = w.Write([]byte(strings.Repeat(" ", maxDockerResponseBytes)))
			_, _ = w.Write([]byte(`]`))
		}, "byte bound"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			refs, report := gatherServiceReferences(context.Background(), dockerOptions(fakeDockerSocket(t, tc.handler)))
			if report.Status != core.CollectorPartial || report.Unknowns != 1 || len(refs) != 0 {
				t.Fatalf("refs=%+v report=%+v", refs, report)
			}
			if !strings.Contains(report.Detail, "could not list Docker containers") || !strings.Contains(report.Detail, tc.want) {
				t.Errorf("detail = %q, want it to name %q", report.Detail, tc.want)
			}
		})
	}
	t.Run("not a socket", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "docker.sock")
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, report := gatherServiceReferences(context.Background(), dockerOptions(file)); report.Status != core.CollectorPartial || report.Unknowns != 1 {
			t.Fatalf("report = %+v", report)
		}
	})
}

func TestDockerSocketAloneActivatesServices(t *testing.T) {
	_, report := gatherServiceReferences(context.Background(), dockerOptions(filepath.Join(t.TempDir(), "docker.sock")))
	if report.Status == core.CollectorSkipped {
		t.Fatalf("services skipped with a Docker socket configured: %+v", report)
	}
}
