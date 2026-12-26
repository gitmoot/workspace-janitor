package collect

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"math/rand/v2"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

type volumeFixture struct {
	Name          string            `json:"Name"`
	CreatedAt     string            `json:"CreatedAt,omitempty"`
	Labels        map[string]string `json:"Labels"`
	Scope         string            `json:"Scope,omitempty"`
	ClusterVolume map[string]any    `json:"ClusterVolume,omitempty"`
}

type usageFixture struct {
	Name      string           `json:"Name"`
	UsageData map[string]int64 `json:"UsageData,omitempty"`
}

// serveVolumes answers the dangling-volume listing with listing and the
// disk-usage query with usage; a nil usage fails that query.
func serveVolumes(t *testing.T, listing string, usage []usageFixture) string {
	t.Helper()
	var usageBody []byte
	if usage != nil {
		var err error
		if usageBody, err = json.Marshal(map[string]any{"Volumes": usage}); err != nil {
			t.Fatal(err)
		}
	}
	return fakeDockerSocket(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/volumes" && r.URL.Query().Get("filters") == `{"dangling":["true"]}`:
			_, _ = w.Write([]byte(listing))
		case r.URL.Path == "/system/df" && r.URL.RawQuery == "type=volume" && usageBody != nil:
			_, _ = w.Write(usageBody)
		default:
			http.Error(w, "unexpected request "+r.URL.String(), http.StatusNotFound)
		}
	})
}

func listing(t *testing.T, volumes []volumeFixture, warnings ...string) string {
	t.Helper()
	body, err := json.Marshal(map[string]any{"Volumes": volumes, "Warnings": warnings})
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

var anon = map[string]string{dockerAnonymousLabel: ""}

// Live 2026-12-10 (fleetup 648398): 390 dangling volumes of removed test
// containers held 29.3G on dev2306. Membership comes from Docker's dangling
// listing, which includes the volumes the disk-usage query does not measure
// (other drivers, mount options); only labelled volumes count as anonymous,
// and only those created within the window are new (#335 post-merge
// review). Swarm cluster volumes, listed whatever the filter, are not
// counted and the summary says so; a plugin's zero creation time is no date
// (#337 post-merge review).
func TestDockerDanglingVolumesCountsWhatDockerListsAsDangling(t *testing.T) {
	since := time.Date(2026, 12, 9, 3, 0, 0, 0, time.UTC)
	hex := strings.Repeat("ab", 32)
	socket := serveVolumes(t, listing(t, []volumeFixture{
		{Name: "old", CreatedAt: "2026-12-02T10:00:00+01:00", Labels: anon, Scope: "local"},
		// Created exactly at the window start, spelled in another zone.
		{Name: "edge", CreatedAt: "2026-12-09T04:00:00+01:00", Labels: anon, Scope: "local"},
		// Not measured by the disk-usage query: an nfs or tmpfs volume.
		{Name: "unmeasured", CreatedAt: "2026-12-10T02:00:00Z", Labels: anon, Scope: "local"},
		{Name: "undated", Labels: anon, Scope: "local"},
		{Name: "plugin", CreatedAt: "0001-01-01T00:00:00Z", Labels: anon, Scope: "local"},
		// Docker 20.10: an unnamed volume created with a user label.
		{Name: hex, CreatedAt: "2026-12-10T01:00:00Z", Labels: map[string]string{"owner": "x"}, Scope: "local"},
		// An explicitly named volume that merely looks random.
		{Name: strings.Repeat("cd", 32), CreatedAt: "2026-12-10T01:00:00Z"},
		{Name: "pgdata", CreatedAt: "2026-12-10T02:00:00Z", Labels: map[string]string{"com.docker.compose.project": "efm"}, Scope: "local"},
		// A Swarm cluster volume sharing its name with an in-use local one.
		{Name: "db", CreatedAt: "2026-12-10T02:00:00Z", Labels: anon, Scope: "global", ClusterVolume: map[string]any{"ID": "cv-1"}},
	}), []usageFixture{
		{Name: "old", UsageData: map[string]int64{"Size": 100, "RefCount": 0}},
		{Name: "edge", UsageData: map[string]int64{"Size": 20, "RefCount": 0}},
		{Name: "undated", UsageData: map[string]int64{"Size": 5, "RefCount": 0}},
		{Name: "plugin", UsageData: map[string]int64{"Size": 1, "RefCount": 0}},
		{Name: hex, UsageData: map[string]int64{"Size": 8192, "RefCount": 0}},
		{Name: strings.Repeat("cd", 32), UsageData: map[string]int64{"Size": -1, "RefCount": 0}},
		{Name: "pgdata", UsageData: map[string]int64{"Size": 7000, "RefCount": 0}},
		// In use, so not listed as dangling.
		{Name: "db", UsageData: map[string]int64{"Size": 1 << 20, "RefCount": 1}},
	})
	got, err := DockerDanglingVolumes(context.Background(), socket, since)
	if err != nil {
		t.Fatal(err)
	}
	oldest := time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC)
	newest := time.Date(2026, 12, 10, 2, 0, 0, 0, time.UTC)
	if got.VolumeTally != (VolumeTally{Count: 5, Bytes: 126, Unsized: 1}) || got.Undated != 2 ||
		got.New != (VolumeTally{Count: 2, Bytes: 20, Unsized: 1}) || !got.Since.Equal(since) ||
		got.Oldest == nil || !got.Oldest.Equal(oldest) || got.Newest == nil || !got.Newest.Equal(newest) ||
		got.Other != (VolumeTally{Count: 3, Bytes: 15192, Unsized: 1}) ||
		len(got.Partial) != 1 || !strings.Contains(got.Partial[0], "1 cluster volumes not counted") {
		t.Fatalf("summary: %+v (oldest %v newest %v)", got, got.Oldest, got.Newest)
	}
}

// What Docker lists stays reported when the rest of its answer is
// incomplete: a size query failure leaves every volume unsized and a
// listing warning (a volume driver failing to list) marks the summary
// partial (#337 post-merge review).
func TestDockerDanglingVolumesReportsAnIncompleteAnswerAsPartial(t *testing.T) {
	since := time.Date(2026, 12, 9, 3, 0, 0, 0, time.UTC)
	volumes := []volumeFixture{
		{Name: "a", CreatedAt: "2026-12-10T01:00:00Z", Labels: anon, Scope: "local"},
		{Name: "b", CreatedAt: "2026-12-10T01:00:00Z", Scope: "local"},
	}
	got, err := DockerDanglingVolumes(context.Background(), serveVolumes(t, listing(t, volumes), nil), since)
	if err != nil || got.VolumeTally != (VolumeTally{Count: 1, Unsized: 1}) || got.New != (VolumeTally{Count: 1, Unsized: 1}) ||
		got.Other != (VolumeTally{Count: 1, Unsized: 1}) || len(got.Partial) != 1 || !strings.HasPrefix(got.Partial[0], "no sizes: ") {
		t.Fatalf("size failure: %+v %v", got, err)
	}
	warning := "volume driver nfs failed to list"
	got, err = DockerDanglingVolumes(context.Background(), serveVolumes(t, listing(t, nil, warning), []usageFixture{}), since)
	if err != nil || got.Count != 0 || !slices.Equal(got.Partial, []string{"Docker warned while listing volumes: " + warning}) {
		t.Fatalf("warning: %+v %v", got, err)
	}
}

func TestDockerDanglingVolumesFailures(t *testing.T) {
	if _, err := DockerDanglingVolumes(context.Background(), filepath.Join(t.TempDir(), "docker.sock"), time.Now()); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing socket: %v", err)
	}
	// An empty listing is a real zero and needs no size query.
	got, err := DockerDanglingVolumes(context.Background(), serveVolumes(t, `{"Volumes":[],"Warnings":null}`, nil), time.Now())
	if err != nil || got.Count != 0 || got.Other.Count != 0 || got.Partial != nil {
		t.Fatalf("empty listing: %+v %v", got, err)
	}
	for name, socket := range map[string]string{
		// An answer without the listing must not read as no volumes.
		"null":     serveVolumes(t, "null", []usageFixture{}),
		"no field": serveVolumes(t, "{}", []usageFixture{}),
		"not json": serveVolumes(t, "<html>", []usageFixture{}),
		"refused": fakeDockerSocket(t, func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "busy", http.StatusServiceUnavailable)
		}),
	} {
		if got, err := DockerDanglingVolumes(context.Background(), socket, time.Now()); err == nil {
			t.Fatalf("%s: no error, %+v", name, got)
		}
	}
}

// Seeded property check over boundary inputs: each generated volume knows
// its scope and whether it is anonymous, sized, dated and new, and the
// summary must agree.
func TestSummariseDanglingVolumesProperties(t *testing.T) {
	since := time.Date(2026, 12, 9, 3, 0, 0, 0, time.UTC)
	rng := rand.New(rand.NewPCG(2026, 1210))
	zones := []*time.Location{time.UTC, time.FixedZone("CET", 3600), time.FixedZone("west", -7*3600)}
	for c := range 300 {
		var volumes []dockerVolume
		sizes := map[string]int64{}
		var want DanglingVolumes
		var oldest, newest *time.Time
		cluster := 0
		for i := range rng.IntN(12) {
			v := dockerVolume{Name: strings.Repeat("0f", 30) + string(rune('a'+i)) + "000", Scope: []string{"local", "local", "", "global"}[rng.IntN(4)]}
			isCluster := rng.IntN(5) == 0
			if isCluster {
				v.ClusterVolume = json.RawMessage(`{"ID":"cv"}`)
			}
			anonymous := false
			switch rng.IntN(4) {
			case 0:
				v.Labels, anonymous = map[string]string{dockerAnonymousLabel: ""}, true
			case 1:
				v.Labels, anonymous = map[string]string{dockerAnonymousLabel: "", "x": "y"}, true
			case 2:
				v.Labels = map[string]string{"x": ""}
			}
			size, sized := []int64{0, 1, 1 << 40}[rng.IntN(3)], rng.IntN(4) != 0
			if sized {
				sizes[v.Name] = size
			}
			// Disk usage measures local volumes only.
			if v.Scope == "global" {
				sized = false
			}
			offset := []time.Duration{-48 * time.Hour, -time.Second, 0, time.Second, time.Hour}[rng.IntN(5)]
			created := since.Add(offset)
			dated := rng.IntN(8) != 0
			if dated {
				v.CreatedAt = created.In(zones[rng.IntN(len(zones))]).Format(time.RFC3339)
			} else {
				v.CreatedAt = []string{"", "yesterday", "2026-12-09 03:00:00", "0001-01-01T00:00:00Z"}[rng.IntN(4)]
			}
			volumes = append(volumes, v)
			tally := func(t *VolumeTally) {
				t.Count++
				if sized {
					t.Bytes += size
				} else {
					t.Unsized++
				}
			}
			switch {
			case isCluster:
				cluster++
				continue
			case !anonymous:
				tally(&want.Other)
				continue
			}
			tally(&want.VolumeTally)
			if !dated {
				want.Undated++
				continue
			}
			if offset >= 0 {
				tally(&want.New)
			}
			if oldest == nil || created.Before(*oldest) {
				oldest = &created
			}
			if newest == nil || created.After(*newest) {
				newest = &created
			}
		}
		got := summariseDanglingVolumes(volumes, sizes, since)
		same := func(a, b *time.Time) bool { return (a == nil) == (b == nil) && (a == nil || a.Equal(*b)) }
		if got.VolumeTally != want.VolumeTally || got.New != want.New || got.Undated != want.Undated ||
			got.Other != want.Other || !same(got.Oldest, oldest) || !same(got.Newest, newest) || (len(got.Partial) != 0) != (cluster != 0) {
			t.Fatalf("case %d: got %+v want %+v cluster %d (oldest %v/%v newest %v/%v)\n%+v", c, got, want, cluster, got.Oldest, oldest, got.Newest, newest, volumes)
		}
	}
}

// #340: Swarm cluster volumes are identified by ClusterVolume, not Scope.
// Ordinary global-scope plugin volumes stay in the tally (unsized, because
// /system/df measures local volumes only), and a listing containing only
// cluster volumes skips /system/df.
func TestDockerDanglingVolumesDistinguishesClusterAndGlobalPlugin(t *testing.T) {
	since := time.Date(2026, 12, 9, 3, 0, 0, 0, time.UTC)
	socket := serveVolumes(t, listing(t, []volumeFixture{
		{Name: "local-ok", CreatedAt: "2026-12-10T01:00:00Z", Labels: anon, Scope: "local"},
		// Ordinary global-scope plugin volume sharing a name with a local /system/df row.
		{Name: "shared", CreatedAt: "2026-12-10T01:00:00Z", Labels: anon, Scope: "global"},
		// Swarm cluster volume: excluded and noted in Partial.
		{Name: "swarm-cv", CreatedAt: "2026-12-10T01:00:00Z", Labels: anon, Scope: "global", ClusterVolume: map[string]any{"ID": "cv-1"}},
	}), []usageFixture{
		{Name: "local-ok", UsageData: map[string]int64{"Size": 50, "RefCount": 0}},
		{Name: "shared", UsageData: map[string]int64{"Size": 9999, "RefCount": 1}},
	})
	got, err := DockerDanglingVolumes(context.Background(), socket, since)
	if err != nil {
		t.Fatal(err)
	}
	if got.VolumeTally != (VolumeTally{Count: 2, Bytes: 50, Unsized: 1}) ||
		len(got.Partial) != 1 || !strings.Contains(got.Partial[0], "1 cluster volumes not counted") {
		t.Fatalf("mixed global plugin and cluster: %+v", got)
	}

	// Only cluster volumes: /system/df must not be called (usage=nil fails if called).
	clusterOnly := serveVolumes(t, listing(t, []volumeFixture{
		{Name: "swarm-only", CreatedAt: "2026-12-10T01:00:00Z", Labels: anon, Scope: "global", ClusterVolume: map[string]any{"ID": "cv-2"}},
	}), nil)
	got, err = DockerDanglingVolumes(context.Background(), clusterOnly, since)
	if err != nil {
		t.Fatal(err)
	}
	if got.Count != 0 || got.Other.Count != 0 ||
		len(got.Partial) != 1 || !strings.Contains(got.Partial[0], "1 cluster volumes not counted") {
		t.Fatalf("cluster-only listing: %+v", got)
	}
}
