package cli

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// volumeDocker serves an empty container listing and, unless failing is
// set, one dangling anonymous volume created now and one created two days
// ago.
func volumeDocker(t *testing.T, failing *atomic.Bool) string {
	t.Helper()
	// Not t.TempDir: a unix socket path must stay under 108 bytes.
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
	now := time.Now().UTC()
	anon := map[string]string{"com.docker.volume.anonymous": ""}
	listing, err := json.Marshal(map[string]any{"Volumes": []map[string]any{
		{"Name": "fresh", "CreatedAt": now.Format(time.RFC3339), "Labels": anon},
		{"Name": "older", "CreatedAt": now.Add(-48 * time.Hour).Format(time.RFC3339), "Labels": anon},
	}})
	if err != nil {
		t.Fatal(err)
	}
	usage, err := json.Marshal(map[string]any{"Volumes": []map[string]any{
		{"Name": "fresh", "UsageData": map[string]int64{"Size": 4096, "RefCount": 0}},
		{"Name": "older", "UsageData": map[string]int64{"Size": 1 << 20, "RefCount": 0}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/containers/json":
			_, _ = w.Write([]byte("[]"))
		case r.URL.Path == "/volumes" && !failing.Load():
			_, _ = w.Write(listing)
		case r.URL.Path == "/system/df":
			_, _ = w.Write(usage)
		default:
			http.Error(w, "fake docker failure", http.StatusInternalServerError)
		}
	}))
	_ = server.Listener.Close()
	server.Listener = listener
	server.Start()
	t.Cleanup(server.Close)
	return socket
}

// fleetup 648398: the daily cycle reports dangling anonymous Docker volumes,
// and a Docker that cannot answer is reported without failing the cycle.
// With service collection off the cycle leaves Docker alone, while report
// volumes still asks on demand (fleetup#492 post-merge review).
func TestCycleReportsDanglingDockerVolumes(t *testing.T) {
	f := newFixture(t)
	var failing atomic.Bool
	f.dockerSocket = volumeDocker(t, &failing)
	root := filepath.Join(f.home, "workspace")
	proc, units := filepath.Join(f.home, "proc"), filepath.Join(f.home, "units")
	for _, path := range []string{root, proc, units} {
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	policy := func(services string) {
		f.writePolicy(t, "roots:\n  - path: "+root+"\n    max_depth: 1\ncollectors:\n  git: false\n  processes: false\n  services: "+services+"\n  proc_root: "+proc+"\n  systemd_dirs:\n    - "+units+"\n  cron_paths: []\n  pm2_dumps: []\nprevention:\n  min_free_percent: 0\n")
	}
	policy("true")
	cycle := func() dockerVolumesReport {
		t.Helper()
		out, stderr, code := f.run(t, "cycle")
		var report cycleReport
		if code != ExitOK || json.Unmarshal([]byte(out), &report) != nil || report.DockerVolumes == nil {
			t.Fatalf("cycle: %d %s %s", code, out, stderr)
		}
		return *report.DockerVolumes
	}
	got := cycle()
	if v := got.Volumes; v == nil || v.Count != 2 || v.Bytes != 1<<20+4096 || v.New.Count != 1 || v.New.Bytes != 4096 {
		t.Fatalf("volumes: %+v %+v", got, got.Volumes)
	}
	failing.Store(true)
	if got := cycle(); got.Volumes != nil || !strings.Contains(got.Unavailable, "docker answered 500") {
		t.Fatalf("failure not reported: %+v", got)
	}

	failing.Store(false)
	policy("false")
	if out, stderr, code := f.run(t, "cycle"); code != ExitOK || strings.Contains(out, "docker_volumes") {
		t.Fatalf("cycle with services off: %d %s %s", code, out, stderr)
	}
	out, stderr, code := f.run(t, "report", "volumes", "--since", "72h")
	if code != ExitOK || !strings.Contains(out, "dangling anonymous:") || !strings.Contains(out, "2 (1.0 MiB)") {
		t.Fatalf("text report: %d %s %s", code, out, stderr)
	}
	out, stderr, code = f.run(t, "--format", "json", "report", "volumes", "--since", "72h")
	var doc struct {
		Kind string              `json:"kind"`
		Data dockerVolumesReport `json:"data"`
	}
	if code != ExitOK || json.Unmarshal([]byte(out), &doc) != nil || doc.Kind != "docker_volumes" || doc.Data.Volumes == nil || doc.Data.Volumes.New.Count != 2 {
		t.Fatalf("json report: %d %s %s", code, out, stderr)
	}
}
