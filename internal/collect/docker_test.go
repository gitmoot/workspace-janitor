package collect

import (
	"context"
	"encoding/json"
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
  "Labels": {"com.docker.compose.project.working_dir": "/srv/releases/6871c29"},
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
	for path, want := range map[string]struct {
		signal, detail string
		subtree        bool
	}{
		"/srv/martian-admin":               {"docker_compose_working_dir", "docker container martian_admin_db (running) compose working_dir", false},
		"/srv/martian-admin/compose.yml":   {"docker_compose_file", "docker container martian_admin_db (running) compose config file", false},
		"/srv/shared/compose.override.yml": {"docker_compose_file", "docker container martian_admin_db (running) compose config file", false},
		"/srv/martian-admin/.env":          {"docker_compose_env_file", "docker container martian_admin_db (running) compose environment file", false},
		"/srv/data/db":                     {"docker_bind_mount", "docker container martian_admin_db (running) bind mount", true},
		"/srv/releases/6871c29":            {"docker_compose_working_dir", "docker container martian_admin_web (exited) compose working_dir", false},
		"/srv/plain":                       {"docker_bind_mount", "docker container plain (created) bind mount", true},
	} {
		ref, ok := got[path]
		if !ok {
			t.Errorf("%s not referenced: %+v", path, refs)
			continue
		}
		if ref.Signal != want.signal || ref.Detail != want.detail || ref.Subtree != want.subtree {
			t.Errorf("%s = %s %q subtree=%t, want %s %q subtree=%t", path, ref.Signal, ref.Detail, ref.Subtree, want.signal, want.detail, want.subtree)
		}
	}
	if len(got) != 7 {
		t.Errorf("unexpected references (volume or root paths must be skipped): %+v", refs)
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

// dockerListing serves one running container "app" with these labels and
// bind mount sources.
func dockerListing(t *testing.T, labels map[string]string, binds ...string) http.HandlerFunc {
	t.Helper()
	mounts := []map[string]string{}
	for _, source := range binds {
		mounts = append(mounts, map[string]string{"Type": "bind", "Source": source})
	}
	body, err := json.Marshal([]map[string]any{{"Id": "dddd", "Names": []string{"/app"}, "State": "running", "Labels": labels, "Mounts": mounts}})
	if err != nil {
		t.Fatal(err)
	}
	return func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }
}

// dockerFixtureDir is a temporary directory spelled without symlinks.
func dockerFixtureDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func mkdirs(t *testing.T, dirs ...string) {
	t.Helper()
	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func findReference(refs []Reference, path, signal string) (Reference, bool) {
	for _, ref := range refs {
		if ref.Path == path && ref.Signal == signal {
			return ref, true
		}
	}
	return Reference{}, false
}

// Review of #275: everything under a bind mount's source is visible in the
// container, so a directory bind protects the entries beneath it.
func TestDockerBindMountProtectsItsSubtree(t *testing.T) {
	root := dockerFixtureDir(t)
	child := filepath.Join(root, "workspace")
	mkdirs(t, child)
	refs, report := gatherServiceReferences(context.Background(), dockerOptions(fakeDockerSocket(t, dockerListing(t, nil, root))))
	if report.Status != core.CollectorRan || report.Unknowns != 0 {
		t.Fatalf("report = %+v", report)
	}
	entries := []core.Entry{{Path: root}, {Path: child}, {Path: filepath.Dir(root)}}
	attachReferences(entries, refs, time.Now())
	for _, entry := range entries {
		if len(entry.Protections) == 0 || !entry.Protections[0].Blocking {
			t.Errorf("%s is not protected by the bind mount of %s: %+v", entry.Path, root, refs)
		}
	}
}

// Review of #275: a path Docker reports through a symlink protects the
// target as well; one whose symlinks cannot be resolved leaves the
// evidence incomplete.
func TestDockerSymlinkedPathsProtectTheTarget(t *testing.T) {
	base := dockerFixtureDir(t)
	release := filepath.Join(base, "releases", "abc")
	mkdirs(t, release)
	current := filepath.Join(base, "current")
	if err := os.Symlink(release, current); err != nil {
		t.Fatal(err)
	}
	labels := map[string]string{
		composeWorkingDirLabel:  current,
		composeConfigFilesLabel: filepath.Join(current, "compose.yml"),
		composeEnvFileLabel:     filepath.Join(current, ".env"),
	}
	refs, report := gatherServiceReferences(context.Background(),
		dockerOptions(fakeDockerSocket(t, dockerListing(t, labels, current, filepath.Join(current, "missing")))))
	if report.Status != core.CollectorRan || report.Unknowns != 0 {
		t.Fatalf("report = %+v", report)
	}
	for _, want := range []struct {
		lexical, resolved, signal string
		subtree                   bool
	}{
		{current, release, "docker_compose_working_dir", false},
		{filepath.Join(current, "compose.yml"), filepath.Join(release, "compose.yml"), "docker_compose_file", false},
		{filepath.Join(current, ".env"), filepath.Join(release, ".env"), "docker_compose_env_file", false},
		{current, release, "docker_bind_mount", true},
		{filepath.Join(current, "missing"), filepath.Join(release, "missing"), "docker_bind_mount", true},
	} {
		if ref, ok := findReference(refs, want.lexical, want.signal); !ok || ref.Subtree != want.subtree {
			t.Errorf("%s %s: lexical reference missing or wrong: %+v", want.signal, want.lexical, refs)
		}
		ref, ok := findReference(refs, want.resolved, want.signal)
		if !ok || ref.Subtree != want.subtree || !strings.HasSuffix(ref.Detail, " through "+want.lexical) {
			t.Errorf("%s %s: resolved reference %s missing or wrong: %+v", want.signal, want.lexical, want.resolved, refs)
		}
	}

	t.Run("unresolvable", func(t *testing.T) {
		loop := filepath.Join(base, "loop")
		if err := os.Symlink(loop, loop); err != nil {
			t.Fatal(err)
		}
		refs, report := gatherServiceReferences(context.Background(),
			dockerOptions(fakeDockerSocket(t, dockerListing(t, nil, filepath.Join(loop, "data")))))
		if report.Status != core.CollectorPartial || report.Unknowns != 1 || !strings.Contains(report.Detail, "could not resolve the bind mount") {
			t.Fatalf("report = %+v", report)
		}
		if _, ok := findReference(refs, filepath.Join(loop, "data"), "docker_bind_mount"); !ok {
			t.Errorf("the lexical reference is dropped: %+v", refs)
		}
	})
}

// Review of #275: whitespace around a Docker-reported path is part of it.
func TestDockerKeepsLiteralWhitespace(t *testing.T) {
	base := dockerFixtureDir(t)
	padded := filepath.Join(base, "dir ")
	mkdirs(t, padded, filepath.Join(base, "dir"))
	refs, report := gatherServiceReferences(context.Background(),
		dockerOptions(fakeDockerSocket(t, dockerListing(t, map[string]string{composeWorkingDirLabel: " " + base + "/"}, padded))))
	if report.Status != core.CollectorRan || report.Unknowns != 0 {
		t.Fatalf("report = %+v", report)
	}
	if len(refs) != 1 || refs[0].Path != padded {
		t.Fatalf("refs = %+v, want only the bind mount of %q (a working_dir with a leading space is not absolute)", refs, padded)
	}
}

// Review of #275: Compose joins config_files and environment_file with
// unescaped commas, so a comma inside a path is kept when the list can be
// resolved and an ambiguous or unresolvable label is incomplete evidence.
func TestDockerComposeLabelCommas(t *testing.T) {
	base := dockerFixtureDir(t)
	t.Run("comma inside a path", func(t *testing.T) {
		override := filepath.Join(base, "config,blue", "compose.yml")
		shared := filepath.Join(base, "shared.yml")
		labels := map[string]string{composeConfigFilesLabel: override + "," + shared, composeEnvFileLabel: filepath.Join(base, "a,b.env")}
		refs, report := gatherServiceReferences(context.Background(), dockerOptions(fakeDockerSocket(t, dockerListing(t, labels))))
		if report.Status != core.CollectorRan || report.Unknowns != 0 {
			t.Fatalf("report = %+v", report)
		}
		for _, want := range []struct{ path, signal string }{
			{override, "docker_compose_file"},
			{shared, "docker_compose_file"},
			{filepath.Join(base, "a,b.env"), "docker_compose_env_file"},
		} {
			if _, ok := findReference(refs, want.path, want.signal); !ok {
				t.Errorf("%s not referenced: %+v", want.path, refs)
			}
		}
		if len(refs) != 3 {
			t.Errorf("unexpected references: %+v", refs)
		}
	})
	mkdirs(t, filepath.Join(base, "a,"))
	for _, tc := range []struct{ name, label string }{
		{"ambiguous", filepath.Join(base, "a") + "," + filepath.Join(base, "b.yml")},
		{"relative", "compose.yml"},
		{"leading comma", "," + filepath.Join(base, "b.yml")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, report := gatherServiceReferences(context.Background(),
				dockerOptions(fakeDockerSocket(t, dockerListing(t, map[string]string{composeConfigFilesLabel: tc.label}))))
			if report.Status != core.CollectorPartial || report.Unknowns != 1 || !strings.Contains(report.Detail, composeConfigFilesLabel) {
				t.Fatalf("report = %+v", report)
			}
		})
	}
}

// Review of #275: only Docker's first answer counts; a redirect is not
// followed.
func TestDockerRedirectIsNotFollowed(t *testing.T) {
	var mu sync.Mutex
	var asked []string
	socket := fakeDockerSocket(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked = append(asked, r.URL.RequestURI())
		mu.Unlock()
		if r.URL.Path == "/containers/json" {
			http.Redirect(w, r, "/other", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte(`[]`))
	})
	_, report := gatherServiceReferences(context.Background(), dockerOptions(socket))
	if report.Status != core.CollectorPartial || report.Unknowns != 1 || !strings.Contains(report.Detail, "302") {
		t.Fatalf("report = %+v", report)
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(asked, []string{"/containers/json?all=1"}) {
		t.Errorf("requests = %v, want only the listing", asked)
	}
}

// Review of #275: the listing must be a JSON array; [] is the empty one.
func TestDockerListingMustBeAnArray(t *testing.T) {
	for body, complete := range map[string]bool{"null": false, " null\n": false, "[]": true} {
		_, report := gatherServiceReferences(context.Background(), dockerOptions(fakeDockerSocket(t,
			func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) })))
		if complete && (report.Status != core.CollectorRan || report.Unknowns != 0) {
			t.Errorf("%q: report = %+v, want complete", body, report)
		}
		if !complete && (report.Status != core.CollectorPartial || report.Unknowns != 1 || !strings.Contains(report.Detail, "not a JSON array")) {
			t.Errorf("%q: report = %+v, want unreadable", body, report)
		}
	}
}

// Review of #275: the request runs within the collector's context and adds
// no deadline of its own; the command timeout bounds the whole collector.
func TestDockerRequestUsesTheCollectorDeadline(t *testing.T) {
	socket := fakeDockerSocket(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`[]`)) })
	opts := dockerOptions(socket)
	opts.Limits.CommandTimeout = time.Nanosecond
	var report core.CollectorReport
	gatherDocker(context.Background(), opts, &report)
	if report.Unknowns != 0 {
		t.Fatalf("the request imposed its own deadline: %+v", report)
	}
	ctx, cancel := context.WithTimeout(context.Background(), -time.Second)
	defer cancel()
	report = core.CollectorReport{}
	gatherDocker(ctx, dockerOptions(socket), &report)
	if report.Unknowns != 1 {
		t.Fatalf("an expired collector deadline was ignored: %+v", report)
	}
}
