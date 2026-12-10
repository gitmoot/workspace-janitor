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

type usage struct {
	Size     int64 `json:"Size"`
	RefCount int64 `json:"RefCount"`
}

type volumeFixture struct {
	Name      string            `json:"Name"`
	CreatedAt string            `json:"CreatedAt,omitempty"`
	Labels    map[string]string `json:"Labels"`
	UsageData *usage            `json:"UsageData"`
}

func serveVolumes(t *testing.T, volumes []volumeFixture) string {
	t.Helper()
	body, err := json.Marshal(map[string]any{"Volumes": volumes})
	if err != nil {
		t.Fatal(err)
	}
	return fakeDockerSocket(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/system/df" || r.URL.RawQuery != "type=volume" {
			http.Error(w, "unexpected request "+r.URL.String(), http.StatusNotFound)
			return
		}
		_, _ = w.Write(body)
	})
}

// Live 2026-12-10 (fleetup 648398): 390 anonymous volumes left by removed
// test containers held 29.3G on dev2306. Only anonymous volumes no container
// uses count, and only those created within the window are new.
func TestDockerDanglingVolumesCountsOnlyUnusedAnonymousVolumes(t *testing.T) {
	since := time.Date(2026, 12, 9, 3, 0, 0, 0, time.UTC)
	anon := map[string]string{dockerAnonymousLabel: ""}
	legacy := strings.Repeat("ab", 32)
	socket := serveVolumes(t, []volumeFixture{
		{Name: "old", CreatedAt: "2026-12-02T10:00:00+01:00", Labels: anon, UsageData: &usage{Size: 100, RefCount: 0}},
		// Created exactly at the window start, spelled in another zone.
		{Name: "edge", CreatedAt: "2026-12-09T04:00:00+01:00", Labels: anon, UsageData: &usage{Size: 20, RefCount: 0}},
		{Name: legacy, CreatedAt: "2026-12-10T01:00:00Z", UsageData: &usage{Size: 3, RefCount: 0}},
		{Name: "unsized", CreatedAt: "2026-12-10T02:00:00Z", Labels: anon, UsageData: &usage{Size: -1, RefCount: 0}},
		{Name: "undated", Labels: anon, UsageData: &usage{Size: 5, RefCount: 0}},
		{Name: "in-use", CreatedAt: "2026-12-10T02:00:00Z", Labels: anon, UsageData: &usage{Size: 1000, RefCount: 1}},
		{Name: "unmeasured", CreatedAt: "2026-12-10T02:00:00Z", Labels: anon, UsageData: &usage{Size: -1, RefCount: -1}},
		{Name: "no-usage", CreatedAt: "2026-12-10T02:00:00Z", Labels: anon},
		{Name: "pgdata", CreatedAt: "2026-12-10T02:00:00Z", Labels: map[string]string{"com.docker.compose.project": "efm"}, UsageData: &usage{Size: 7000, RefCount: 0}},
		{Name: strings.Repeat("cd", 32), CreatedAt: "2026-12-10T02:00:00Z", Labels: map[string]string{"owner": "x"}, UsageData: &usage{Size: 9000, RefCount: 0}},
	})
	got, err := DockerDanglingVolumes(context.Background(), socket, since)
	if err != nil {
		t.Fatal(err)
	}
	oldest := time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC)
	newest := time.Date(2026, 12, 10, 2, 0, 0, 0, time.UTC)
	if got.Count != 5 || got.Bytes != 128 || got.Unsized != 1 || got.Undated != 1 || got.Unknown != 2 ||
		got.New != (VolumeTally{Count: 3, Bytes: 23}) || !got.Since.Equal(since) ||
		got.Oldest == nil || !got.Oldest.Equal(oldest) || got.Newest == nil || !got.Newest.Equal(newest) {
		t.Fatalf("summary: %+v (oldest %v newest %v)", got, got.Oldest, got.Newest)
	}
}

func TestDockerDanglingVolumesFailures(t *testing.T) {
	if _, err := DockerDanglingVolumes(context.Background(), filepath.Join(t.TempDir(), "docker.sock"), time.Now()); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing socket: %v", err)
	}
	for name, handler := range map[string]http.HandlerFunc{
		"refused":  func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "busy", http.StatusServiceUnavailable) },
		"not json": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) },
	} {
		if _, err := DockerDanglingVolumes(context.Background(), fakeDockerSocket(t, handler), time.Now()); err == nil {
			t.Fatalf("%s: no error", name)
		}
	}
}

// Seeded property check over boundary inputs: each generated volume knows
// whether it is dangling, anonymous, sized, dated and new, and the summary
// must agree with those facts.
func TestSummariseDanglingVolumesProperties(t *testing.T) {
	since := time.Date(2026, 12, 9, 3, 0, 0, 0, time.UTC)
	rng := rand.New(rand.NewPCG(2026, 1210))
	zones := []*time.Location{time.UTC, time.FixedZone("CET", 3600), time.FixedZone("west", -7*3600)}
	for c := range 300 {
		var volumes []dockerVolume
		var want DanglingVolumes
		var oldest, newest *time.Time
		for range rng.IntN(12) {
			v := dockerVolume{Name: "named"}
			anonymous := false
			switch rng.IntN(4) {
			case 0:
				v.Labels, anonymous = map[string]string{dockerAnonymousLabel: ""}, true
			case 1:
				v.Name, anonymous = strings.Repeat("0f", 32), true
			case 2:
				v.Name, v.Labels = strings.Repeat("0f", 32), map[string]string{"x": ""}
			}
			ref := []int64{-1, 0, 0, 1, 2}[rng.IntN(5)]
			size := []int64{-1, 0, 1, 1 << 40}[rng.IntN(4)]
			if rng.IntN(6) != 0 {
				v.UsageData = &struct {
					Size     int64 `json:"Size"`
					RefCount int64 `json:"RefCount"`
				}{size, ref}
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
				continue
			}
			if v.UsageData == nil || ref < 0 {
				want.Unknown++
				continue
			}
			if ref != 0 {
				continue
			}
			want.Count++
			if size < 0 {
				want.Unsized++
				size = 0
			}
			want.Bytes += size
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
		got := summariseDanglingVolumes(volumes, since)
		same := func(a, b *time.Time) bool { return (a == nil) == (b == nil) && (a == nil || a.Equal(*b)) }
		if got.VolumeTally != want.VolumeTally || got.New != want.New || got.Unsized != want.Unsized ||
			got.Undated != want.Undated || got.Unknown != want.Unknown || !same(got.Oldest, oldest) || !same(got.Newest, newest) {
			t.Fatalf("case %d: got %+v want %+v (oldest %v/%v newest %v/%v)\n%+v", c, got, want, got.Oldest, oldest, got.Newest, newest, volumes)
		}
	}
}
