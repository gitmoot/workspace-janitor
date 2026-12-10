package collect

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"math/rand/v2"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type volumeFixture struct {
	Name      string            `json:"Name"`
	CreatedAt string            `json:"CreatedAt,omitempty"`
	Labels    map[string]string `json:"Labels"`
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

func listing(t *testing.T, volumes []volumeFixture) string {
	t.Helper()
	body, err := json.Marshal(map[string]any{"Volumes": volumes, "Warnings": nil})
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

// Live 2026-12-10 (fleetup 648398): 390 dangling volumes of removed test
// containers held 29.3G on dev2306. Membership comes from Docker's dangling
// listing, which includes the volumes the disk-usage query does not measure
// (other drivers, mount options); only labelled volumes count as anonymous,
// and only those created within the window are new (#335 post-merge
// review).
func TestDockerDanglingVolumesCountsWhatDockerListsAsDangling(t *testing.T) {
	since := time.Date(2026, 12, 9, 3, 0, 0, 0, time.UTC)
	anon := map[string]string{dockerAnonymousLabel: ""}
	hex := strings.Repeat("ab", 32)
	socket := serveVolumes(t, listing(t, []volumeFixture{
		{Name: "old", CreatedAt: "2026-12-02T10:00:00+01:00", Labels: anon},
		// Created exactly at the window start, spelled in another zone.
		{Name: "edge", CreatedAt: "2026-12-09T04:00:00+01:00", Labels: anon},
		// Not measured by the disk-usage query: an nfs or tmpfs volume.
		{Name: "unmeasured", CreatedAt: "2026-12-10T02:00:00Z", Labels: anon},
		{Name: "undated", Labels: anon},
		// Docker 20.10: an unnamed volume created with a user label.
		{Name: hex, CreatedAt: "2026-12-10T01:00:00Z", Labels: map[string]string{"owner": "x"}},
		// An explicitly named volume that merely looks random.
		{Name: strings.Repeat("cd", 32), CreatedAt: "2026-12-10T01:00:00Z"},
		{Name: "pgdata", CreatedAt: "2026-12-10T02:00:00Z", Labels: map[string]string{"com.docker.compose.project": "efm"}},
	}), []usageFixture{
		{Name: "old", UsageData: map[string]int64{"Size": 100, "RefCount": 0}},
		{Name: "edge", UsageData: map[string]int64{"Size": 20, "RefCount": 0}},
		{Name: "undated", UsageData: map[string]int64{"Size": 5, "RefCount": 0}},
		{Name: hex, UsageData: map[string]int64{"Size": 8192, "RefCount": 0}},
		{Name: strings.Repeat("cd", 32), UsageData: map[string]int64{"Size": -1, "RefCount": 0}},
		{Name: "pgdata", UsageData: map[string]int64{"Size": 7000, "RefCount": 0}},
		// In use, so not listed as dangling.
		{Name: "live", UsageData: map[string]int64{"Size": 1 << 30, "RefCount": 1}},
	})
	got, err := DockerDanglingVolumes(context.Background(), socket, since)
	if err != nil {
		t.Fatal(err)
	}
	oldest := time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC)
	newest := time.Date(2026, 12, 10, 2, 0, 0, 0, time.UTC)
	if got.VolumeTally != (VolumeTally{Count: 4, Bytes: 125}) || got.Unsized != 1 || got.Undated != 1 ||
		got.New != (VolumeTally{Count: 2, Bytes: 20}) || !got.Since.Equal(since) ||
		got.Oldest == nil || !got.Oldest.Equal(oldest) || got.Newest == nil || !got.Newest.Equal(newest) ||
		got.Other != (VolumeTally{Count: 3, Bytes: 15192}) || got.OtherUnsized != 1 {
		t.Fatalf("summary: %+v (oldest %v newest %v)", got, got.Oldest, got.Newest)
	}
}

func TestDockerDanglingVolumesFailures(t *testing.T) {
	if _, err := DockerDanglingVolumes(context.Background(), filepath.Join(t.TempDir(), "docker.sock"), time.Now()); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing socket: %v", err)
	}
	// An empty listing is a real zero and needs no size query.
	got, err := DockerDanglingVolumes(context.Background(), serveVolumes(t, `{"Volumes":[],"Warnings":null}`, nil), time.Now())
	if err != nil || got.Count != 0 || got.Other.Count != 0 {
		t.Fatalf("empty listing: %+v %v", got, err)
	}
	dangling := listing(t, []volumeFixture{{Name: "a", Labels: map[string]string{dockerAnonymousLabel: ""}}})
	for name, socket := range map[string]string{
		// An answer without the listing must not read as no volumes.
		"null":         serveVolumes(t, "null", []usageFixture{}),
		"no field":     serveVolumes(t, "{}", []usageFixture{}),
		"not json":     serveVolumes(t, "<html>", []usageFixture{}),
		"size refused": serveVolumes(t, dangling, nil),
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
// whether it is anonymous, sized, dated and new, and the summary must agree.
func TestSummariseDanglingVolumesProperties(t *testing.T) {
	since := time.Date(2026, 12, 9, 3, 0, 0, 0, time.UTC)
	rng := rand.New(rand.NewPCG(2026, 1210))
	zones := []*time.Location{time.UTC, time.FixedZone("CET", 3600), time.FixedZone("west", -7*3600)}
	for c := range 300 {
		var volumes []dockerVolume
		sizes := map[string]int64{}
		var want DanglingVolumes
		var oldest, newest *time.Time
		for i := range rng.IntN(12) {
			v := dockerVolume{Name: strings.Repeat("0f", 32)[:60] + string(rune('a'+i%26)) + "000"}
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
			} else {
				size = 0
			}
			offset := []time.Duration{-48 * time.Hour, -time.Second, 0, time.Second, time.Hour}[rng.IntN(5)]
			created := since.Add(offset)
			dated := rng.IntN(8) != 0
			if dated {
				v.CreatedAt = created.In(zones[rng.IntN(len(zones))]).Format(time.RFC3339)
			} else {
				v.CreatedAt = []string{"", "yesterday", "2026-12-09 03:00:00"}[rng.IntN(3)]
			}
			volumes = append(volumes, v)
			if !anonymous {
				want.Other.Count++
				want.Other.Bytes += size
				if !sized {
					want.OtherUnsized++
				}
				continue
			}
			want.Count++
			want.Bytes += size
			if !sized {
				want.Unsized++
			}
			if !dated {
				want.Undated++
				continue
			}
			if offset >= 0 {
				want.New.Count++
				want.New.Bytes += size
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
		if got.VolumeTally != want.VolumeTally || got.New != want.New || got.Unsized != want.Unsized || got.Undated != want.Undated ||
			got.Other != want.Other || got.OtherUnsized != want.OtherUnsized || !same(got.Oldest, oldest) || !same(got.Newest, newest) {
			t.Fatalf("case %d: got %+v want %+v (oldest %v/%v newest %v/%v)\n%+v", c, got, want, got.Oldest, oldest, got.Newest, newest, volumes)
		}
	}
}
