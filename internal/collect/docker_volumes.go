package collect

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"time"
)

// dockerAnonymousLabel is the label Docker (23 and later) puts on every
// anonymous volume. Older engines leave no mark, so a volume without it is
// reported as other, never guessed from its name.
const dockerAnonymousLabel = "com.docker.volume.anonymous"

// dockerVolume is the part of one GET /volumes entry the report reads.
type dockerVolume struct {
	Name      string            `json:"Name"`
	CreatedAt string            `json:"CreatedAt"`
	Labels    map[string]string `json:"Labels"`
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
type VolumeTally struct {
	Count int   `json:"count"`
	Bytes int64 `json:"bytes"`
}

// DanglingVolumes summarises the Docker volumes no container, running or
// stopped, uses. The anonymous ones (Docker's anonymous label) are what is
// left of containers removed without their volumes.
type DanglingVolumes struct {
	VolumeTally
	// Unsized counts anonymous dangling volumes Docker reported no size
	// for (it measures only local volumes without mount options); Bytes
	// excludes them.
	Unsized int `json:"unsized,omitempty"`
	// Since starts the window New counts: volumes created at or after it.
	Since time.Time   `json:"since"`
	New   VolumeTally `json:"new"`
	// Oldest and Newest are the creation times of the anonymous dangling
	// volumes; Undated counts those whose creation time Docker did not
	// report.
	Oldest  *time.Time `json:"oldest,omitempty"`
	Newest  *time.Time `json:"newest,omitempty"`
	Undated int        `json:"undated,omitempty"`
	// Other is every other dangling volume: named ones, and anonymous ones
	// from engines older than Docker 23, which carry no label.
	Other        VolumeTally `json:"other"`
	OtherUnsized int         `json:"other_unsized,omitempty"`
}

// danglingVolumesPath lists the volumes no container references.
var danglingVolumesPath = "/volumes?filters=" + url.QueryEscape(`{"dangling":["true"]}`)

// DockerDanglingVolumes asks the Docker Engine at socket, read-only, which
// volumes no container references and how large they are, and summarises
// them. Docker measures every volume to answer the size query, which takes
// a while on a busy host, so ctx should allow it. A missing socket returns
// an error matching fs.ErrNotExist.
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
		return DanglingVolumes{}, err
	}
	var usage struct {
		Volumes []dockerVolumeUsage `json:"Volumes"`
	}
	if len(volumes) != 0 {
		if err := dockerGet(ctx, socket, "/system/df?type=volume", "volume usage", &usage); err != nil {
			return DanglingVolumes{}, err
		}
	}
	sizes := make(map[string]int64, len(usage.Volumes))
	for _, u := range usage.Volumes {
		if u.UsageData != nil && u.UsageData.Size >= 0 {
			sizes[u.Name] = u.UsageData.Size
		}
	}
	return summariseDanglingVolumes(volumes, sizes, since), nil
}

// summariseDanglingVolumes tallies volumes, all dangling, with the sizes
// Docker measured by name.
func summariseDanglingVolumes(volumes []dockerVolume, sizes map[string]int64, since time.Time) DanglingVolumes {
	summary := DanglingVolumes{Since: since.UTC()}
	for _, volume := range volumes {
		size, sized := sizes[volume.Name]
		if _, anonymous := volume.Labels[dockerAnonymousLabel]; !anonymous {
			summary.Other.Count++
			summary.Other.Bytes += size
			if !sized {
				summary.OtherUnsized++
			}
			continue
		}
		summary.Count++
		summary.Bytes += size
		if !sized {
			summary.Unsized++
		}
		created, err := time.Parse(time.RFC3339, volume.CreatedAt)
		if err != nil {
			summary.Undated++
			continue
		}
		created = created.UTC()
		if !created.Before(summary.Since) {
			summary.New.Count++
			summary.New.Bytes += size
		}
		if summary.Oldest == nil || created.Before(*summary.Oldest) {
			summary.Oldest = &created
		}
		if summary.Newest == nil || created.After(*summary.Newest) {
			summary.Newest = &created
		}
	}
	return summary
}
