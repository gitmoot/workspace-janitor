package cli

import (
	"reflect"
	"testing"

	"github.com/gitmoot/workspace-janitor/internal/config"
)

// The scan and the removal recheck build their service sources from policy
// through one helper, which maps every source the policy configures.
func TestServiceSourcesFromPolicy(t *testing.T) {
	paths := config.Paths{Home: "/home/op", StateDir: "/home/op/.local/state/janitor"}
	policy := config.DefaultPolicy(paths)
	policy.Roots = []config.Root{{Path: "/repos"}}
	policy.Report.Roots = []string{"/reports"}
	policy.Collectors.SystemdDirs = []string{"/etc/systemd/system"}
	policy.Collectors.CronPaths = []string{"/etc/crontab"}
	policy.Collectors.PM2Dumps = []string{"/root/.pm2/dump.pm2"}
	policy.Collectors.ConfigFiles = []string{"/etc/app.yaml"}
	policy.Gitmoot.Database = "/var/lib/gitmoot/db.sqlite"
	policy.Collectors.StagehandDirs = []string{"/etc/stagehand/pipelines"}
	policy.Collectors.StagehandStateDir = "/var/lib/stagehand"
	policy.Collectors.DockerSocket = "/run/docker.sock "

	sources := serviceSources(policy)
	value := reflect.ValueOf(sources)
	for i := range value.NumField() {
		if value.Field(i).IsZero() {
			t.Errorf("ServiceSources.%s is not mapped from policy", value.Type().Field(i).Name)
		}
	}
	if sources.DockerSocket != policy.Collectors.DockerSocket {
		t.Errorf("DockerSocket = %q, want %q", sources.DockerSocket, policy.Collectors.DockerSocket)
	}
	recheck := cleanupEngine(&env{}, nil, paths, policy).Collect.ServiceSources
	if !reflect.DeepEqual(recheck, sources) {
		t.Errorf("removal recheck sources = %+v, scan sources = %+v", recheck, sources)
	}
}
