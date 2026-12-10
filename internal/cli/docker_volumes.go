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
	"github.com/gitmoot/workspace-janitor/internal/config"
	"github.com/gitmoot/workspace-janitor/internal/output"
)

// dockerVolumesTimeout bounds the Docker disk-usage call: Docker measures
// every volume to answer (28 s for 408 volumes on dev2306 at load ~60,
// 2026-12-10).
const dockerVolumesTimeout = 5 * time.Minute

// dockerVolumesReport is the dangling anonymous Docker volume report. It
// only reports; nothing removes the volumes.
type dockerVolumesReport struct {
	Socket string `json:"socket"`
	// Unavailable says why there is no summary: no socket configured, no
	// Docker on the host, or the error Docker's answer failed with.
	Unavailable string                   `json:"unavailable,omitempty"`
	Volumes     *collect.DanglingVolumes `json:"volumes,omitempty"`
}

// dockerVolumes reports the dangling anonymous volumes of the Docker Engine
// at policy's collectors.docker_socket, counting as new those created
// within window before now. A failure is reported, not returned: the report
// is advisory.
func dockerVolumes(ctx context.Context, policy config.Policy, now time.Time, window time.Duration) dockerVolumesReport {
	report := dockerVolumesReport{Socket: policy.Collectors.DockerSocket}
	if report.Socket == "" {
		report.Unavailable = "collectors.docker_socket is not set"
		return report
	}
	ctx, cancel := context.WithTimeout(ctx, dockerVolumesTimeout)
	defer cancel()
	volumes, err := collect.DockerDanglingVolumes(ctx, report.Socket, now.Add(-window))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		report.Unavailable = "no Docker socket at " + report.Socket
	case err != nil:
		report.Unavailable = fmt.Sprintf("could not read Docker volume usage through %s: %v", report.Socket, err)
	default:
		report.Volumes = &volumes
	}
	return report
}

func reportVolumesCommand() *command {
	return &command{
		name:    "volumes",
		usage:   "janitor report volumes [--since DURATION]",
		summary: "Report dangling anonymous Docker volumes (count, size, new ones); never removes them",
		long: "Asks the Docker Engine at collectors.docker_socket, read-only, for its volumes'\n" +
			"disk usage and summarises the anonymous volumes no container, running or\n" +
			"stopped, uses: what is left of containers removed without their volumes.\n" +
			"--since sets the window the new ones are counted in (default 24h). Docker keeps\n" +
			"no record of the container or image that created a removed container's volume.",
		register: func(fs *flag.FlagSet) func(ctx context.Context, e *env, args []string) error {
			since := fs.Duration("since", 24*time.Hour, "count volumes created within this window as new")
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
				policy, err := e.loadPolicy(ctx)
				if err != nil {
					return err
				}
				report := dockerVolumes(ctx, policy, time.Now(), *since)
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
		return fmt.Sprintf("%d (%s)", t.Count, output.HumanBytes(t.Bytes))
	}
	fields = append(fields,
		output.Field{Key: "dangling anonymous:", Value: sized(v.VolumeTally)},
		output.Field{Key: "new since " + v.Since.Format(time.RFC3339) + ":", Value: sized(v.New)},
		output.Field{Key: "oldest:", Value: when(v.Oldest)},
		output.Field{Key: "newest:", Value: when(v.Newest)},
	)
	for _, extra := range []struct {
		key string
		n   int
	}{{"unsized:", v.Unsized}, {"undated:", v.Undated}, {"use unknown:", v.Unknown}} {
		if extra.n != 0 {
			fields = append(fields, output.Field{Key: extra.key, Value: strconv.Itoa(extra.n)})
		}
	}
	return output.WriteFields(e.stdout, fields)
}
