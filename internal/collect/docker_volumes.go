package collect

import (
	"context"
	"regexp"
	"time"
)

// dockerAnonymousLabel is the label Docker (23 and later) puts on every
// anonymous volume.
const dockerAnonymousLabel = "com.docker.volume.anonymous"

// anonymousVolumeName is the random name Docker gives an anonymous volume.
// Before Docker 23 it was the only mark of one.
var anonymousVolumeName = regexp.MustCompile(`^[0-9a-f]{64}$`)

// dockerVolume is the part of one GET /system/df?type=volume entry the
// report reads.
type dockerVolume struct {
	Name      string            `json:"Name"`
	CreatedAt string            `json:"CreatedAt"`
	Labels    map[string]string `json:"Labels"`
	UsageData *struct {
		Size     int64 `json:"Size"`
		RefCount int64 `json:"RefCount"`
	} `json:"UsageData"`
}

// VolumeTally counts volumes and the bytes Docker measured in them.
type VolumeTally struct {
	Count int   `json:"count"`
	Bytes int64 `json:"bytes"`
}

// DanglingVolumes summarises the anonymous Docker volumes no container,
// running or stopped, uses: what is left of containers removed without
// their volumes.
type DanglingVolumes struct {
	VolumeTally
	// Unsized counts dangling volumes Docker reported no size for; Bytes
	// excludes them.
	Unsized int `json:"unsized,omitempty"`
	// Since starts the window New counts: volumes created at or after it.
	Since time.Time   `json:"since"`
	New   VolumeTally `json:"new"`
	// Oldest and Newest are the creation times of the dangling volumes;
	// Undated counts those whose creation time Docker did not report.
	Oldest  *time.Time `json:"oldest,omitempty"`
	Newest  *time.Time `json:"newest,omitempty"`
	Undated int        `json:"undated,omitempty"`
	// Unknown counts anonymous volumes whose use Docker did not report, so
	// they are not counted as dangling.
	Unknown int `json:"unknown,omitempty"`
}

// DockerDanglingVolumes asks the Docker Engine at socket, read-only, for
// its volumes' disk usage and summarises the dangling anonymous ones. Docker
// measures every volume to answer, which takes a while on a busy host, so
// ctx should allow it. A missing socket returns an error matching
// fs.ErrNotExist.
func DockerDanglingVolumes(ctx context.Context, socket string, since time.Time) (DanglingVolumes, error) {
	var usage struct {
		Volumes []dockerVolume `json:"Volumes"`
	}
	if err := dockerGet(ctx, socket, "/system/df?type=volume", "volume usage", &usage); err != nil {
		return DanglingVolumes{}, err
	}
	return summariseDanglingVolumes(usage.Volumes, since), nil
}

func summariseDanglingVolumes(volumes []dockerVolume, since time.Time) DanglingVolumes {
	summary := DanglingVolumes{Since: since.UTC()}
	for _, volume := range volumes {
		if _, labelled := volume.Labels[dockerAnonymousLabel]; !labelled && (len(volume.Labels) != 0 || !anonymousVolumeName.MatchString(volume.Name)) {
			continue
		}
		if volume.UsageData == nil || volume.UsageData.RefCount < 0 {
			summary.Unknown++
			continue
		}
		if volume.UsageData.RefCount != 0 {
			continue
		}
		size := volume.UsageData.Size
		summary.Count++
		if size < 0 {
			summary.Unsized++
			size = 0
		}
		summary.Bytes += size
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
