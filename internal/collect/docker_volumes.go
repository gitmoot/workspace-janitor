package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"time"
)

// dockerAnonymousLabel is the label Docker (23 and later) puts on every
// anonymous volume. Older engines leave no mark, so a volume without it is
// reported as other, never guessed from its name.
const dockerAnonymousLabel = "com.docker.volume.anonymous"

// dockerVolume is the part of one GET /volumes entry the report reads.
type dockerVolume struct {
	Name          string            `json:"Name"`
	CreatedAt     string            `json:"CreatedAt"`
	Labels        map[string]string `json:"Labels"`
	Scope         string            `json:"Scope"`
	ClusterVolume json.RawMessage   `json:"ClusterVolume"`
}

// isCluster reports whether v is a Swarm cluster volume. Docker appends
// cluster volumes to GET /volumes regardless of the dangling filter, so
// whether one is in use is unknown.
func (v dockerVolume) isCluster() bool {
	raw := bytes.TrimSpace(v.ClusterVolume)
	return len(raw) > 0 && !bytes.Equal(raw, []byte("null"))
}

// dockerVolumeUsage is the part of one GET /system/df?type=volume entry the
// report reads.
type dockerVolumeUsage struct {
	Name      string `json:"Name"`
	UsageData *struct {
		Size int64 `json:"Size"`
	} `json:"UsageData"`
}

// VolumeTally counts volumes and the bytes Docker measured in them.
// Unsized counts the volumes Docker reported no size for; Bytes excludes
// them.
type VolumeTally struct {
	Count   int   `json:"count"`
	Bytes   int64 `json:"bytes"`
	Unsized int   `json:"unsized,omitempty"`
}

func (t *VolumeTally) add(size int64, sized bool) {
	t.Count++
	if sized {
		t.Bytes += size
	} else {
		t.Unsized++
	}
}

// DanglingVolumes summarises the local Docker volumes no container,
// running or stopped, uses. The anonymous ones (Docker's anonymous label)
// are what is left of containers removed without their volumes.
//
// Partial lists collection gaps beyond Unsized and Undated (such as
// omitted cluster volumes, listing warnings, or a failed size query).
// Unsized and Undated report their own gaps, so an empty Partial alone
// does not mean the summary is complete.
type DanglingVolumes struct {
	VolumeTally
	// Since starts the window New counts: volumes created at or after it.
	Since time.Time   `json:"since"`
	New   VolumeTally `json:"new"`
	// Oldest and Newest are the creation times of the anonymous dangling
	// volumes; Undated counts those whose creation time Docker did not
	// report.
	Oldest  *time.Time `json:"oldest,omitempty"`
	Newest  *time.Time `json:"newest,omitempty"`
	Undated int        `json:"undated,omitempty"`
	// Other is every other local dangling volume: named ones, and
	// anonymous ones from engines older than Docker 23, which carry no
	// label.
	Other   VolumeTally `json:"other"`
	Partial []string    `json:"partial,omitempty"`
}

// danglingVolumesPath lists the volumes no container references.
var danglingVolumesPath = "/volumes?filters=" + url.QueryEscape(`{"dangling":["true"]}`)

// DockerDanglingVolumes asks the Docker Engine at socket, read-only, which
// volumes no container references and how large they are, and summarises
// them. Docker measures every volume to answer the size query, which takes
// a while on a busy host, so ctx should allow it. Only a failed listing is
// an error; anything the listing or the size query leaves uncertain is
// named in Partial. A missing socket returns an error matching
// fs.ErrNotExist.
func DockerDanglingVolumes(ctx context.Context, socket string, since time.Time) (DanglingVolumes, error) {
	var listing map[string]json.RawMessage
	if err := dockerGet(ctx, socket, danglingVolumesPath, "volume listing", &listing); err != nil {
		return DanglingVolumes{}, err
	}
	raw, ok := listing["Volumes"]
	if !ok {
		return DanglingVolumes{}, errors.New("the volume listing has no Volumes field")
	}
	var volumes []dockerVolume
	if err := json.Unmarshal(raw, &volumes); err != nil {
		return DanglingVolumes{}, fmt.Errorf("could not parse the volume listing: %w", err)
	}
	var warnings []string
	if raw, ok := listing["Warnings"]; ok {
		if err := json.Unmarshal(raw, &warnings); err != nil {
			warnings = []string{"unreadable listing warnings: " + string(raw)}
		}
	}
	reportable, cluster := splitClusterVolumes(volumes)
	var sizes map[string]int64
	var sizeErr error
	if len(reportable) != 0 {
		var usage struct {
			Volumes []dockerVolumeUsage `json:"Volumes"`
		}
		if sizeErr = dockerGet(ctx, socket, "/system/df?type=volume", "volume usage", &usage); sizeErr == nil {
			sizes = make(map[string]int64, len(usage.Volumes))
			for _, u := range usage.Volumes {
				if u.UsageData != nil && u.UsageData.Size >= 0 {
					sizes[u.Name] = u.UsageData.Size
				}
			}
		}
	}
	summary := summariseReportableVolumes(reportable, cluster, sizes, since)
	for _, warning := range warnings {
		summary.Partial = append(summary.Partial, "Docker warned while listing volumes: "+warning)
	}
	if sizeErr != nil {
		summary.Partial = append(summary.Partial, "no sizes: "+sizeErr.Error())
	}
	return summary, nil
}

func splitClusterVolumes(volumes []dockerVolume) (reportable []dockerVolume, cluster int) {
	for _, volume := range volumes {
		if volume.isCluster() {
			cluster++
			continue
		}
		reportable = append(reportable, volume)
	}
	return reportable, cluster
}

// summariseDanglingVolumes tallies volumes, all listed as dangling, with
// the sizes Docker measured for local volumes by name.
func summariseDanglingVolumes(volumes []dockerVolume, sizes map[string]int64, since time.Time) DanglingVolumes {
	reportable, cluster := splitClusterVolumes(volumes)
	return summariseReportableVolumes(reportable, cluster, sizes, since)
}

func summariseReportableVolumes(volumes []dockerVolume, cluster int, sizes map[string]int64, since time.Time) DanglingVolumes {
	summary := DanglingVolumes{Since: since.UTC()}
	for _, volume := range volumes {
		var size int64
		var sized bool
		// Disk usage measures local volumes only, so a global-scope plugin
		// volume stays unsized rather than matching a same-named local row.
		if volume.Scope == "" || volume.Scope == "local" {
			size, sized = sizes[volume.Name]
		}
		if _, anonymous := volume.Labels[dockerAnonymousLabel]; !anonymous {
			summary.Other.add(size, sized)
			continue
		}
		summary.add(size, sized)
		created, err := time.Parse(time.RFC3339, volume.CreatedAt)
		// Volume plugins leave the creation time at Go's zero value.
		if err != nil || created.IsZero() {
			summary.Undated++
			continue
		}
		created = created.UTC()
		if !created.Before(summary.Since) {
			summary.New.add(size, sized)
		}
		if summary.Oldest == nil || created.Before(*summary.Oldest) {
			summary.Oldest = &created
		}
		if summary.Newest == nil || created.After(*summary.Newest) {
			summary.Newest = &created
		}
	}
	if cluster != 0 {
		summary.Partial = append(summary.Partial, fmt.Sprintf("%d cluster volumes not counted: Docker does not say whether they are used", cluster))
	}
	return summary
}
