//go:build linux

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gitmoot/workspace-janitor/internal/core"
)

// serveBinds has docker list one running container binding sources (none:
// no container at all).
func serveBinds(t *testing.T, docker *fakeDocker, sources ...string) {
	t.Helper()
	body := []byte(`[]`)
	if len(sources) > 0 {
		mounts := []map[string]string{}
		for _, source := range sources {
			mounts = append(mounts, map[string]string{"Type": "bind", "Source": source})
		}
		var err error
		body, err = json.Marshal([]map[string]any{{"Id": "dddd", "Names": []string{"/app"}, "State": "running", "Mounts": mounts}})
		if err != nil {
			t.Fatal(err)
		}
	}
	docker.serve(string(body))
}

// Review of #279: the configured Docker socket is consulted by the scan
// and by the removal recheck alike. A container's bind mount protects the
// workspaces under it in a scan and refuses the expiry of a quarantined
// item whose original path it covers; once the container is gone the same
// expiry goes through.
func TestDockerBindProtectsScanAndRefusesRelease(t *testing.T) {
	f := newFixture(t)
	docker := newFakeDocker(t)
	f.dockerSocket = docker.socket
	cache, _, receipt := quarantinedCache(t, f)
	root := filepath.Dir(cache)
	project := filepath.Join(root, "project")
	if err := os.MkdirAll(project, 0o700); err != nil {
		t.Fatal(err)
	}
	scan := func() core.Entry {
		t.Helper()
		out, stderr, code := f.run(t, "--format", "json", "scan")
		var doc scanDocument
		if code != ExitOK || json.Unmarshal([]byte(out), &doc) != nil {
			t.Fatalf("scan: %d %s %s", code, stderr, out)
		}
		for _, entry := range doc.Data.Entries {
			if entry.Path == project {
				return entry
			}
		}
		t.Fatalf("scan did not inventory %s: %s", project, out)
		return core.Entry{}
	}
	dockerProtected := func(entry core.Entry) bool {
		for _, protection := range entry.Protections {
			if protection.Kind == core.ProtectServiceReference && strings.Contains(protection.Reason, "docker container app") {
				return true
			}
		}
		return false
	}
	if dockerProtected(scan()) {
		t.Fatal("protected by Docker before any container binds it")
	}

	serveBinds(t, docker, root)
	if entry := scan(); !dockerProtected(entry) {
		t.Fatalf("%s not protected by the bind mount of %s: %+v", project, root, entry.Protections)
	}
	out, stderr, code := f.run(t, "cycle")
	var refused cycleReport
	if code != ExitOK || json.Unmarshal([]byte(out), &refused) != nil {
		t.Fatalf("cycle: %d %s %s", code, stderr, out)
	}
	if refused.Expiry != "checked" || !strings.Contains(refused.ExpiryReport, "refused") || !strings.Contains(refused.ExpiryReport, "docker container app") {
		t.Fatalf("expiry was not refused by the bind mount: %+v", refused)
	}
	if _, err := os.Stat(receipt.Destination); err != nil {
		t.Fatalf("the quarantined copy under a bind mount was deleted: %v", err)
	}

	serveBinds(t, docker)
	if _, stderr, code := f.run(t, "cycle"); code != ExitOK {
		t.Fatalf("cycle without the container: %s", stderr)
	}
	if _, err := os.Stat(receipt.Destination); !os.IsNotExist(err) {
		t.Fatalf("expiry did not go through once the container was gone: %v", err)
	}
}
