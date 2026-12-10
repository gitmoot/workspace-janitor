package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"strconv"
	"time"

	"github.com/gitmoot/workspace-janitor/internal/collect"
	"github.com/gitmoot/workspace-janitor/internal/output"
)

// dockerVolumesTimeout bounds the Docker volume calls: Docker measures
// every volume to answer the size query (28 s for 408 volumes on dev2306 at
// load ~60, 2026-12-10).
const dockerVolumesTimeout = 5 * time.Minute

// dockerVolumesWindow is the window new volumes are counted in, by the
// cycle and by default in report volumes.
const dockerVolumesWindow = 24 * time.Hour

// dockerVolumesReport is the dangling Docker volume report. It only
// reports; nothing removes the volumes.
type dockerVolumesReport struct {
	Socket string `json:"socket"`
	// Unavailable says why there is no summary: no socket configured, no
	// Docker on the host, or the error Docker's answer failed with.
	Unavailable string                   `json:"unavailable,omitempty"`
	Volumes     *collect.DanglingVolumes `json:"volumes,omitempty"`
}

// dockerVolumes reports the dangling volumes of the Docker Engine at
// socket, counting as new those created within window before now. A
// failure is reported, not returned: the report is advisory.
func dockerVolumes(ctx context.Context, socket string, now time.Time, window time.Duration) dockerVolumesReport {
	report := dockerVolumesReport{Socket: socket}
	if socket == "" {
		report.Unavailable = "collectors.docker_socket is not set"
		return report
	}
	ctx, cancel := context.WithTimeout(ctx, dockerVolumesTimeout)
	defer cancel()
	volumes, err := collect.DockerDanglingVolumes(ctx, socket, now.Add(-window))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		report.Unavailable = "no Docker socket at " + socket
	case err != nil:
		report.Unavailable = fmt.Sprintf("could not read Docker volumes through %s: %v", socket, err)
	default:
		report.Volumes = &volumes
	}
	return report
}

func reportVolumesCommand() *command {
	return &command{
		name:    "volumes",
		usage:   "janitor report volumes [--since DURATION]",
		summary: "Report dangling Docker volumes (count, size, new anonymous ones); never removes them",
		long: "Asks the Docker Engine at collectors.docker_socket, read-only, which volumes\n" +
			"no container, running or stopped, uses, and how large they are. Anonymous\n" +
			"ones (Docker 23+ labels them) are what is left of containers removed without\n" +
			"their volumes; every other dangling volume is counted apart. --since sets the\n" +
			"window new anonymous volumes are counted in. Docker keeps no record of the\n" +
			"container or image that created a removed container's volume.",
		register: func(fs *flag.FlagSet) func(ctx context.Context, e *env, args []string) error {
			since := fs.Duration("since", dockerVolumesWindow, "count volumes created within this window as new")
			return func(ctx context.Context, e *env, args []string) error {
				if len(args) > 0 {
					return &usageError{msg: "report volumes takes no arguments"}
				}
				if *since <= 0 {
					return &usageError{msg: "--since must be positive"}
				}
				format, err := e.format()
				if err != nil {
					return err
				}
				policy, err := e.loadFilePolicy()
				if err != nil {
					return err
				}
				report := dockerVolumes(ctx, policy.Collectors.DockerSocket, time.Now(), *since)
				if format == output.FormatJSON {
					return output.WriteJSON(e.stdout, "docker_volumes", report)
				}
				return writeDockerVolumes(e, report)
			}
		},
	}
}

func writeDockerVolumes(e *env, report dockerVolumesReport) error {
	fields := []output.Field{{Key: "socket:", Value: report.Socket}}
	if report.Volumes == nil {
		fields = append(fields, output.Field{Key: "unavailable:", Value: report.Unavailable})
		return output.WriteFields(e.stdout, fields)
	}
	v := report.Volumes
	when := func(t *time.Time) string {
		if t == nil {
			return "-"
		}
		return t.Format(time.RFC3339)
	}
	sized := func(t collect.VolumeTally) string {
		s := fmt.Sprintf("%d (%s)", t.Count, output.HumanBytes(t.Bytes))
		if t.Unsized != 0 {
			s += ", " + strconv.Itoa(t.Unsized) + " unsized"
		}
		return s
	}
	fields = append(fields,
		output.Field{Key: "dangling anonymous:", Value: sized(v.VolumeTally)},
		output.Field{Key: "new since " + v.Since.Format(time.RFC3339) + ":", Value: sized(v.New)},
		output.Field{Key: "oldest:", Value: when(v.Oldest)},
		output.Field{Key: "newest:", Value: when(v.Newest)},
	)
	if v.Undated != 0 {
		fields = append(fields, output.Field{Key: "undated:", Value: strconv.Itoa(v.Undated)})
	}
	fields = append(fields, output.Field{Key: "other dangling:", Value: sized(v.Other)})
	for _, reason := range v.Partial {
		fields = append(fields, output.Field{Key: "partial:", Value: reason})
	}
	return output.WriteFields(e.stdout, fields)
}
