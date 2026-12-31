package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gitmoot/workspace-janitor/internal/core"
)

func fixturePaths(t *testing.T) Paths {
	t.Helper()
	home := t.TempDir()
	paths, err := ResolvePaths(fixtureEnv(home, nil), Overrides{})
	if err != nil {
		t.Fatalf("ResolvePaths: %v", err)
	}
	return paths
}

func parse(t *testing.T, paths Paths, document string) (Policy, error) {
	t.Helper()
	return ParsePolicy([]byte(document), paths, filepath.Join(paths.ConfigDir, "policy.yaml"))
}

func TestParsePolicyRejectsUnknownField(t *testing.T) {
	paths := fixturePaths(t)
	_, err := parse(t, paths, "version: 1\nroots:\n  - path: /repos\njev:\n  colour: blue\n")
	if err == nil {
		t.Fatal("expected an unknown field to be rejected")
	}
	cfgErr, ok := err.(*Error)
	if !ok {
		t.Fatalf("error type = %T, want *config.Error", err)
	}
	fields := cfgErr.Fields()
	if len(fields) != 1 || fields[0].Field != "colour" {
		t.Fatalf("fields = %v, want one error for \"colour\"", fields)
	}
	if !strings.Contains(fields[0].Message, "unknown field") {
		t.Errorf("message = %q, want it to name the unknown field", fields[0].Message)
	}
}

func TestParsePolicyReportsEveryInvalidField(t *testing.T) {
	paths := fixturePaths(t)
	_, err := parse(t, paths, strings.Join([]string{
		"version: 2",
		"roots:",
		"  - path: relative/path",
		"    max_depth: -1",
		"  - path: /repos",
		"  - path: /repos",
		"retention:",
		"  default: 45d",
		"  archived: 2d",
		"jev:",
		"  enabled: true",
		"  model: \"\"",
		"",
	}, "\n"))
	if err == nil {
		t.Fatal("expected validation to fail")
	}
	cfgErr, ok := err.(*Error)
	if !ok {
		t.Fatalf("error type = %T, want *config.Error", err)
	}
	want := []string{
		"version",
		"roots[0].path",
		"roots[0].max_depth",
		"roots[2].path",
		"retention.default",
		"retention.archived",
		"jev.model",
	}
	got := map[string]string{}
	for _, fe := range cfgErr.Fields() {
		got[fe.Field] = fe.Message
	}
	for _, field := range want {
		if _, ok := got[field]; !ok {
			t.Errorf("missing field error for %q; got %v", field, cfgErr.Fields())
		}
	}
	if !strings.Contains(got["roots[2].path"], "duplicates") {
		t.Errorf("duplicate root message = %q", got["roots[2].path"])
	}
}

// An explicitly written zero must fail validation. Silently replacing it with
// a default would disable a bound the operator believed they had set.
func TestParsePolicyKeepsExplicitZeroValues(t *testing.T) {
	paths := fixturePaths(t)
	_, err := parse(t, paths, "roots:\n  - path: /repos\njev:\n  max_batch: 0\nlimits:\n  git_timeout: 0s\n  max_entries: 0\n")
	if err == nil {
		t.Fatal("expected explicit zero values to be rejected")
	}
	message := err.Error()
	for _, want := range []string{"jev.max_batch", "limits.git_timeout", "limits.max_entries"} {
		if !strings.Contains(message, want) {
			t.Errorf("error %q does not mention %q", message, want)
		}
	}
}

func TestCacheBoundsRejectNegativeValues(t *testing.T) {
	paths := fixturePaths(t)
	_, err := parse(t, paths, "caches:\n  - name: uv\n    path: ~/repo/.uv-cache\n    max_bytes: -1\n    ttl: -1h\n")
	if err == nil {
		t.Fatal("negative cache thresholds were accepted")
	}
	for _, field := range []string{"caches[0].max_bytes", "caches[0].ttl"} {
		if !strings.Contains(err.Error(), field) {
			t.Errorf("error %q does not identify %s", err, field)
		}
	}
}

func TestPreventionDefaultsAndInvalidBounds(t *testing.T) {
	paths := fixturePaths(t)
	policy, err := parse(t, paths, "roots:\n  - path: ~/repos\n")
	if err != nil {
		t.Fatal(err)
	}
	if policy.Prevention.DeepInterval.Duration() != 7*24*time.Hour ||
		policy.Prevention.AlertInterval.Duration() != 24*time.Hour ||
		policy.Prevention.AutoExpire {
		t.Fatalf("old policy enabled unexpected background mutation or lost cadence: %+v", policy.Prevention)
	}
	_, err = parse(t, paths, "prevention:\n  deep_interval: 0s\n  alert_interval: 0s\n  min_free_bytes: -1\n  min_free_percent: 101\n")
	if err == nil {
		t.Fatal("invalid prevention thresholds were accepted")
	}
	for _, field := range []string{"prevention.deep_interval", "prevention.alert_interval", "prevention.min_free_bytes", "prevention.min_free_percent"} {
		if !strings.Contains(err.Error(), field) {
			t.Errorf("validation did not identify %s: %v", field, err)
		}
	}
}

func TestParsePolicyAppliesDefaultsForOmittedKeys(t *testing.T) {
	paths := fixturePaths(t)
	policy, err := parse(t, paths, "roots:\n  - path: ~/repos\n    max_depth: 3\n")
	if err != nil {
		t.Fatalf("ParsePolicy: %v", err)
	}
	if policy.Version != PolicyVersion {
		t.Errorf("version = %d, want %d", policy.Version, PolicyVersion)
	}
	if policy.Limits.GitTimeout.Duration() != 5*time.Second {
		t.Errorf("git timeout = %s, want 5s", policy.Limits.GitTimeout)
	}
	if policy.Jev.Enabled {
		t.Error("jev must default to disabled")
	}
	if policy.Retention.Default != core.Retention30Days {
		t.Errorf("retention default = %q, want 30d", policy.Retention.Default)
	}
	if policy.Retention.QuarantineDir != paths.QuarantineDir {
		t.Errorf("quarantine dir = %q, want %q", policy.Retention.QuarantineDir, paths.QuarantineDir)
	}
	want := filepath.Join(paths.Home, "repos")
	if len(policy.Roots) != 1 || policy.Roots[0].Path != want {
		t.Fatalf("roots = %+v, want a single expanded root %q", policy.Roots, want)
	}
	if !policy.FromFile {
		t.Error("FromFile must be true for a parsed document")
	}
}

// Built-in protections are additive: a document listing its own protected
// paths must not silently drop the credential patterns shipped by default.
func TestParsePolicyKeepsBuiltinProtections(t *testing.T) {
	paths := fixturePaths(t)
	policy, err := parse(t, paths, "roots:\n  - path: /repos\nprotect:\n  paths:\n    - /srv/data\n  name_patterns:\n    - \"*.tar\"\n")
	if err != nil {
		t.Fatalf("ParsePolicy: %v", err)
	}
	if !contains(policy.Protect.Paths, "/srv/data") {
		t.Errorf("declared protected path missing: %v", policy.Protect.Paths)
	}
	if !contains(policy.Protect.Paths, filepath.Join(paths.Home, ".ssh")) {
		t.Errorf("built-in protected path missing: %v", policy.Protect.Paths)
	}
	if !contains(policy.Protect.NamePatterns, "*.tar") || !contains(policy.Protect.NamePatterns, "*.pem") {
		t.Errorf("name patterns = %v, want both declared and built-in entries", policy.Protect.NamePatterns)
	}
}

func TestParsePolicyNeverEnter(t *testing.T) {
	paths := fixturePaths(t)
	policy, err := parse(t, paths, "version: 1\nroots:\n  - path: /repos\nprotect:\n  never_enter: [/repos/seat/held]\n")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(policy.Protect.Paths, "/repos/seat/held") {
		t.Errorf("a never_enter directory is not a protected path: %v", policy.Protect.Paths)
	}
	for _, bad := range []string{"held", "/repos", "/"} {
		if _, err := parse(t, paths, "version: 1\nroots:\n  - path: /repos\nprotect:\n  never_enter: ["+bad+"]\n"); err == nil {
			t.Errorf("never_enter %q was accepted", bad)
		}
	}
}

// protect.published_name_matches accepts only its documented values, and an
// omitted value stays omitted (refuse).
func TestParsePolicyPublishedNameMatches(t *testing.T) {
	paths := fixturePaths(t)
	for _, value := range []string{"", "refuse", "allow"} {
		document := "roots:\n  - path: /repos\n"
		if value != "" {
			document += "protect:\n  published_name_matches: " + value + "\n"
		}
		policy, err := parse(t, paths, document)
		if err != nil {
			t.Fatalf("%q: ParsePolicy: %v", value, err)
		}
		data, err := json.Marshal(policy.Protect)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(string(data), `"published_name_matches"`); got != (value != "") ||
			(value != "" && !strings.Contains(string(data), `"published_name_matches":"`+value+`"`)) {
			t.Errorf("%q: effective protect = %s", value, data)
		}
	}
	if _, err := parse(t, paths, "roots:\n  - path: /repos\nprotect:\n  published_name_matches: yes\n"); err == nil || !strings.Contains(err.Error(), "protect.published_name_matches") {
		t.Fatalf("an unknown published_name_matches value was accepted: %v", err)
	}
}

func TestParsePolicyRejectsEmptyAndMultiDocument(t *testing.T) {
	paths := fixturePaths(t)
	if _, err := parse(t, paths, ""); err == nil {
		t.Error("expected an empty policy file to be rejected")
	}
	_, err := parse(t, paths, "roots:\n  - path: /repos\n---\nroots:\n  - path: /other\n")
	if err == nil {
		t.Fatal("expected a multi-document policy file to be rejected")
	}
	if !strings.Contains(err.Error(), "exactly one YAML document") {
		t.Errorf("error = %v, want a single-document complaint", err)
	}
}

func TestParsePolicyRejectsBadDuration(t *testing.T) {
	paths := fixturePaths(t)
	_, err := parse(t, paths, "roots:\n  - path: /repos\nlimits:\n  git_timeout: soon\n")
	if err == nil {
		t.Fatal("expected an invalid duration to be rejected")
	}
	if !strings.Contains(err.Error(), "invalid duration") {
		t.Errorf("error = %v, want an invalid duration complaint", err)
	}
}

func TestLoadPolicyWithoutFileUsesDefaults(t *testing.T) {
	paths := fixturePaths(t)
	policy, err := LoadPolicy(paths)
	if err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}
	if policy.FromFile {
		t.Error("FromFile must be false when no policy file exists")
	}
	if !strings.Contains(policy.Source, "built-in defaults") {
		t.Errorf("source = %q, want it to name the built-in defaults", policy.Source)
	}
	if len(policy.Roots) != 1 || policy.Roots[0].Path != paths.Home {
		t.Errorf("default roots = %+v, want the fixture home", policy.Roots)
	}
}

// A present but broken file must fail. Falling back to defaults would run
// with protections the operator never approved.
func TestLoadPolicyNeverFallsBackForBrokenFile(t *testing.T) {
	paths := fixturePaths(t)
	if err := os.MkdirAll(paths.ConfigDir, DirMode); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(paths.PolicyFile, []byte("roots: [oops\n"), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	if _, err := LoadPolicy(paths); err == nil {
		t.Fatal("expected a broken policy file to fail rather than fall back to defaults")
	}
}

func TestLoadPolicyReadsFile(t *testing.T) {
	paths := fixturePaths(t)
	if err := os.MkdirAll(paths.ConfigDir, DirMode); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	document := "version: 1\nroots:\n  - path: /repos\ncaches:\n  - name: go-build\n    path: ~/.cache/go-build\n"
	if err := os.WriteFile(paths.PolicyFile, []byte(document), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	policy, err := LoadPolicy(paths)
	if err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}
	if policy.Source != paths.PolicyFile {
		t.Errorf("source = %q, want %q", policy.Source, paths.PolicyFile)
	}
	if len(policy.Caches) != 1 {
		t.Fatalf("caches = %+v, want one rule", policy.Caches)
	}
	cache := policy.Caches[0]
	if cache.Path != filepath.Join(paths.Home, ".cache", "go-build") {
		t.Errorf("cache path = %q, want the expanded home path", cache.Path)
	}
	if cache.Action != core.ActionInvestigate {
		t.Errorf("cache action = %q, want the conservative default %q", cache.Action, core.ActionInvestigate)
	}
	if cache.Retention != core.Retention30Days {
		t.Errorf("cache retention = %q, want the policy default", cache.Retention)
	}
}

func contains(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}

// The documented example must stay loadable: a rename or a removed field
// would otherwise leave operators copying a policy the tool rejects.
func TestExamplePolicyDocumentIsValid(t *testing.T) {
	paths := fixturePaths(t)
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "policy.example.yaml"))
	if err != nil {
		t.Fatalf("read example policy: %v", err)
	}
	policy, err := ParsePolicy(data, paths, "docs/policy.example.yaml")
	if err != nil {
		t.Fatalf("documented example policy does not load: %v", err)
	}
	if len(policy.Roots) == 0 || len(policy.Caches) == 0 {
		t.Errorf("example policy lost its roots or cache rules: %+v", policy)
	}
}

// The quarantine directory is where apply moves things. Wherever the policy
// puts it, it must be protected, or a scan root containing it could propose
// acting on the tool's own staging area.
func TestParsePolicyProtectsConfiguredQuarantineDir(t *testing.T) {
	paths := fixturePaths(t)
	policy, err := parse(t, paths, "roots:\n  - path: /srv\nretention:\n  quarantine_dir: /srv/quarantine\n")
	if err != nil {
		t.Fatalf("ParsePolicy: %v", err)
	}
	if policy.Retention.QuarantineDir != "/srv/quarantine" {
		t.Fatalf("quarantine dir = %q", policy.Retention.QuarantineDir)
	}
	if !contains(policy.Protect.Paths, "/srv/quarantine") {
		t.Errorf("configured quarantine directory is unprotected: %v", policy.Protect.Paths)
	}
}

func TestDefaultPolicyProtectsStateAndQuarantine(t *testing.T) {
	paths := fixturePaths(t)
	policy := DefaultPolicy(paths)
	for _, want := range []string{paths.StateDir, paths.QuarantineDir, filepath.Join(paths.Home, ".gitmoot")} {
		if !contains(policy.Protect.Paths, want) {
			t.Errorf("default protections missing %q: %v", want, policy.Protect.Paths)
		}
	}
}

// With no home, the defaults have no root to derive. The failure must say
// what to do rather than complain about an empty list the operator never
// wrote.
func TestLoadPolicyWithoutHomeDemandsAPolicyFile(t *testing.T) {
	dir := t.TempDir()
	paths, err := ResolvePaths(MapLookup(map[string]string{}), Overrides{
		ConfigDir: filepath.Join(dir, "config"),
		StateDir:  filepath.Join(dir, "state"),
		CacheDir:  filepath.Join(dir, "cache"),
	})
	if err != nil {
		t.Fatalf("ResolvePaths: %v", err)
	}
	_, err = LoadPolicy(paths)
	if err == nil {
		t.Fatal("expected a run with no home and no policy file to fail")
	}
	message := err.Error()
	for _, want := range []string{paths.PolicyFile, EnvHome, "at least one root"} {
		if !strings.Contains(message, want) {
			t.Errorf("error %q does not mention %q", message, want)
		}
	}

	// With a policy file declaring a root, the same no-home run works.
	if err := EnsureDirs(paths); err != nil {
		t.Fatalf("EnsureDirs: %v", err)
	}
	if err := os.WriteFile(paths.PolicyFile, []byte("roots:\n  - path: /srv/work\n"), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	policy, err := LoadPolicy(paths)
	if err != nil {
		t.Fatalf("LoadPolicy with an explicit policy and no home: %v", err)
	}
	if len(policy.Roots) != 1 || policy.Roots[0].Path != "/srv/work" {
		t.Errorf("roots = %+v", policy.Roots)
	}
}

func TestEnsureDirsCreatesQuarantine(t *testing.T) {
	paths := fixturePaths(t)
	if err := EnsureDirs(paths); err != nil {
		t.Fatalf("EnsureDirs: %v", err)
	}
	for _, dir := range []string{paths.ConfigDir, paths.StateDir, paths.CacheDir, paths.QuarantineDir} {
		info, err := os.Stat(dir)
		if err != nil {
			t.Errorf("stat %s: %v", dir, err)
			continue
		}
		if perm := info.Mode().Perm(); perm != DirMode.Perm() {
			t.Errorf("%s mode = %o, want %o", dir, perm, DirMode.Perm())
		}
	}
}

// Project markers are detected with one lstat each, so a glob could never
// match. Accepting one and silently ignoring it would be worse than an
// error: the operator would believe a classification rule is in force.
func TestProjectMarkerGlobsAreRejected(t *testing.T) {
	paths := fixturePaths(t)
	_, err := parse(t, paths, strings.Join([]string{
		"roots:",
		"  - path: /repos",
		"classification:",
		"  project_markers:",
		"    - \"*.csproj\"",
		"    - go.mod",
		"    - sub/dir.mod",
		"    - \".\"",
		"    - \"..\"",
		"    - \"/\"",
		"",
	}, "\n"))
	if err == nil {
		t.Fatal("expected a glob in project_markers to be rejected")
	}
	message := err.Error()
	// "." lstats the directory itself, ".." its parent, and "/" the root,
	// so any of them would mark every scanned directory as a project. A
	// nested path is merely not a marker, and the message must not claim
	// otherwise.
	for _, want := range []string{
		"project_markers[0]", "literal file name",
		"project_markers[2]", "project_markers[3]", "project_markers[4]", "project_markers[5]",
	} {
		if !strings.Contains(message, want) {
			t.Errorf("error %q does not mention %q", message, want)
		}
	}
	for _, line := range strings.Split(message, "\n") {
		if !strings.Contains(line, "sub/dir.mod") {
			continue
		}
		if strings.Contains(line, "match every directory") {
			t.Errorf("the message for a nested path overclaims: %q", line)
		}
	}
	if !strings.Contains(message, "\"/\", which would match every directory") {
		t.Errorf("the message for %q must say it matches everything: %q", "/", message)
	}

	// Literal markers remain valid, and the other lists still take globs.
	if _, err := parse(t, paths, strings.Join([]string{
		"roots:",
		"  - path: /repos",
		"classification:",
		"  project_markers: [go.mod, .git]",
		"  cache_names: [\"*-cache\"]",
		"",
	}, "\n")); err != nil {
		t.Errorf("literal markers and glob cache names must be accepted: %v", err)
	}
}

// Only OpenRouter's hosted System One endpoint or loopback HTTP is
// accepted. The policy names a credential variable, never the key.
func TestJevProviderSettingsAreValidated(t *testing.T) {
	paths := fixturePaths(t)
	_, err := parse(t, paths, strings.Join([]string{
		"roots:",
		"  - path: /repos",
		"jev:",
		"  endpoint: http://api.example.invalid/v1/systemone",
		"  api_key_env: \"not a name\"",
		"  max_state_tokens: 50000",
		"  min_confidence: 1.5",
		"  max_retries: 9",
		"",
	}, "\n"))
	if err == nil {
		t.Fatal("expected invalid provider settings to be rejected")
	}
	for _, want := range []string{
		"jev.endpoint", "jev.api_key_env", "jev.max_state_tokens", "jev.min_confidence", "jev.max_retries",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err.Error(), want)
		}
	}

	for _, endpoint := range []string{
		"https://openrouter.ai/api/v1/systemone",
		"http://127.0.0.1:8080/v1/systemone",
		"http://localhost:9/v1/systemone",
	} {
		if _, err := parse(t, paths, "roots:\n  - path: /repos\njev:\n  endpoint: "+endpoint+"\n"); err != nil {
			t.Errorf("endpoint %s must be accepted: %v", endpoint, err)
		}
	}
	for _, endpoint := range []string{
		"https://api.typesafe.ai/v1/systemone",
		"https://example.invalid/v1/systemone",
		"https://openrouter.ai/api/v1/systemone?redirect=1",
	} {
		if _, err := parse(t, paths, "roots:\n  - path: /repos\njev:\n  endpoint: "+endpoint+"\n"); err == nil {
			t.Errorf("endpoint %s must be rejected before any request", endpoint)
		}
	}
	for _, model := range []string{"~typesafe/jev-latest"} {
		if _, err := parse(t, paths, "roots:\n  - path: /repos\njev:\n  model: "+model+"\n"); err != nil {
			t.Errorf("canonical rolling alias %s must be accepted: %v", model, err)
		}
	}
	for _, model := range []string{"typesafe/jev-1.13", "jev-1.13", "typesafe/jev-1.14", "typesafe/jev-latest", "jev-latest", `""`} {
		if _, err := parse(t, paths, "roots:\n  - path: /repos\njev:\n  model: "+model+"\n"); err == nil {
			t.Errorf("noncanonical model %s must be rejected", model)
		}
	}

	// There is no field for the key itself: a key in the policy file is an
	// unknown field, not a silently accepted secret.
	_, err = parse(t, paths, "roots:\n  - path: /repos\njev:\n  api_key: sk-should-never-be-here\n")
	if err == nil || !strings.Contains(err.Error(), "api_key") {
		t.Errorf("a key in the policy must be rejected, got %v", err)
	}
}

// Standing cache trims are a deletion authority, so anything but the
// supported kinds with an absolute binary and positive bound is refused.
func TestCacheTrimsRejectUnsupportedOrUnbounded(t *testing.T) {
	paths := fixturePaths(t)
	_, err := parse(t, paths, `prevention:
  cache_trims:
    - kind: go-build
      path: relative/go-build
      binary: go
      max_bytes: 0
    - kind: docker-builder
      path: /var/lib/docker
      binary: /usr/bin/docker
      max_bytes: 1
    - kind: npm-cache
      binary: /usr/bin/docker
      max_bytes: 1
`)
	if err == nil {
		t.Fatal("invalid cache trims were accepted")
	}
	for _, field := range []string{"cache_trims[0].path", "cache_trims[0].binary", "cache_trims[0].max_bytes", "cache_trims[1].path", "cache_trims[2].kind"} {
		if !strings.Contains(err.Error(), field) {
			t.Errorf("error %q does not identify %s", err, field)
		}
	}
	if _, err := parse(t, paths, "prevention:\n  cache_trims:\n    - kind: go-build\n      path: /root/.cache/go-build\n      binary: /usr/local/go/bin/go\n      max_bytes: 2147483648\n    - kind: docker-builder\n      binary: /usr/bin/docker\n      max_bytes: 2147483648\n"); err != nil {
		t.Fatalf("valid cache trims rejected: %v", err)
	}
}

// The image, module-cache and pnpm-store trims each require their own fields:
// docker-images an age of at least a day in whole hours, no path and only
// repo:tag glob keep patterns; go-mod and pnpm-store a canonical path not
// holding their binary and no keep; and none may target an archive_only root
// (for docker-images, containerd's root too).
func TestNewCacheTrimKindsRequireTheirFields(t *testing.T) {
	paths := fixturePaths(t)
	_, err := parse(t, paths, `roots:
  - path: /var/lib/containerd
    archive_only: true
prevention:
  cache_trims:
    - kind: docker-images
      path: /var/lib/docker
      binary: /usr/bin/docker
      min_age: 23h
      max_bytes: -1
      keep: ['phobos-workspace-mcp:*', 'no-tag', 'bad:[', 'web:1@sha256:abc', 'registry:5000/app', 'app:']
    - kind: docker-images
      binary: /usr/bin/docker
      min_age: 36h30m
    - kind: go-mod
      path: /
      binary: /go/bin/go
      max_bytes: 0
      min_age: 48h
      keep: ['go:*']
    - kind: pnpm-store
      path: /srv/pnpm-store/v11
      binary: /srv/pnpm-store/v11/pnpm
      max_bytes: 1
    - kind: pnpm-store
      path: /root/.local/share/pnpm/store/v11
      binary: /usr/bin/pnpm
      max_bytes: 1
    - kind: pnpm-store
      path: /root/.local/share/pnpm/store/v11
      binary: /usr/bin/pnpm
      max_bytes: 2
`)
	if err == nil {
		t.Fatal("invalid cache trims were accepted")
	}
	for _, field := range []string{"cache_trims[0].path", "cache_trims[0].min_age", "cache_trims[0].max_bytes",
		"cache_trims[0].keep[1]", "cache_trims[0].keep[2]", "cache_trims[0].keep[3]", "cache_trims[0].keep[4]",
		"cache_trims[0].keep[5]", "cache_trims[1].min_age", `cache_trims[1].path: overlaps archive_only root "/var/lib/containerd"`,
		"cache_trims[2].path", "cache_trims[2].max_bytes", "cache_trims[2].min_age", "cache_trims[2].keep",
		"cache_trims[3].binary", "cache_trims[5]: duplicates"} {
		if !strings.Contains(err.Error(), field) {
			t.Errorf("error %q does not identify %s", err, field)
		}
	}
	for _, field := range []string{"cache_trims[4]", "cache_trims[0].keep[0]"} {
		if strings.Contains(err.Error(), field) {
			t.Errorf("valid trim refused: %q mentions %s", err, field)
		}
	}
	if _, err := parse(t, paths, `prevention:
  cache_trims:
    - kind: docker-images
      binary: /usr/bin/docker
      min_age: 168h
    - kind: docker-images
      binary: /usr/bin/docker
      min_age: 24h
      max_bytes: 10737418240
    - kind: go-mod
      path: /root/go/pkg/mod
      binary: /root/.local/toolchains/go1.26.4/bin/go
      max_bytes: 8589934592
    - kind: pnpm-store
      path: /root/.local/share/pnpm/store/v11
      binary: /root/.nvm/versions/node/v22.23.2/bin/pnpm
      max_bytes: 2147483648
`); err == nil || !strings.Contains(err.Error(), "cache_trims[1]: duplicates") {
		t.Fatalf("two docker-images trims not refused as duplicates: %v", err)
	}
	if _, err := parse(t, paths, `prevention:
  cache_trims:
    - kind: docker-images
      binary: /usr/bin/docker
      min_age: 24h
      max_bytes: 10737418240
      keep:
        - 'phobos-workspace-mcp:*'
        - 'openwa-location:*'
        - 'registry.example:5000/team/*:v[0-9]*'
    - kind: go-mod
      path: /root/go/pkg/mod
      binary: /root/.local/toolchains/go1.26.4/bin/go
      max_bytes: 8589934592
    - kind: pnpm-store
      path: /root/.local/share/pnpm/store/v11
      binary: /root/.nvm/versions/node/v22.23.2/bin/pnpm
      max_bytes: 2147483648
`); err != nil {
		t.Fatalf("valid cache trims rejected: %v", err)
	}
}

// cargo-target takes a canonical path and no binary, may be configured once
// per target directory, and only it takes min_idle.
func TestCargoTargetTrimFields(t *testing.T) {
	paths := fixturePaths(t)
	_, err := parse(t, paths, `prevention:
  cache_trims:
    - kind: cargo-target
      path: relative/target
      binary: /usr/bin/cargo
      max_bytes: 0
      min_idle: -1h
    - kind: go-build
      path: /root/.cache/go-build
      binary: /usr/local/go/bin/go
      max_bytes: 1
      min_idle: 1h
`)
	if err == nil {
		t.Fatal("invalid cargo-target trim accepted")
	}
	for _, field := range []string{"cache_trims[0].path", "cache_trims[0].binary", "cache_trims[0].max_bytes", "cache_trims[0].min_idle", "cache_trims[1].min_idle"} {
		if !strings.Contains(err.Error(), field) {
			t.Errorf("error %q does not identify %s", err, field)
		}
	}
	if _, err := parse(t, paths, "prevention:\n  cache_trims:\n    - kind: cargo-target\n      path: /root/.cache/herdr-net-target\n      max_bytes: 4294967296\n    - kind: cargo-target\n      path: /root/.cache/other-target\n      max_bytes: 1\n      min_idle: 30m\n"); err != nil {
		t.Fatalf("valid cargo-target trims rejected: %v", err)
	}
}

// versioned_work needs a one-star base-name pattern and a keep count;
// archive_only cannot be combined with report_only.
func TestVersionedWorkAndArchiveOnlyValidation(t *testing.T) {
	paths := fixturePaths(t)
	_, err := parse(t, paths, `roots:
  - path: /srv/state
    archive_only: true
    report_only: true
workspace_archive_categories:
  - name: bad
    kind: versioned_work
    roots: [/srv/state]
    match: "admin-*-v*"
    keep_newest: 0
    archive:
      directory: /mnt/archive
`)
	if err == nil {
		t.Fatal("invalid versioned_work/archive_only accepted")
	}
	for _, field := range []string{"roots[0].archive_only", ".match", ".keep_newest"} {
		if !strings.Contains(err.Error(), field) {
			t.Errorf("error %q does not identify %s", err, field)
		}
	}
	c := WorkspaceArchiveCategory{Kind: CategoryVersionedWork, Match: "admin-v*-work", KeepNewest: 3}
	for name, want := range map[string]int64{"admin-v0116-work": 116, "admin-v0116-reset-r5-work": 116, "admin-v0130-work": 130} {
		if got, ok := c.Version(name); !ok || got != want {
			t.Errorf("Version(%q) = %d %v, want %d", name, got, ok, want)
		}
	}
	for _, name := range []string{"enrollment-work", "admin-vX-work", "admin-v0116"} {
		if _, ok := c.Version(name); ok {
			t.Errorf("Version(%q) matched", name)
		}
	}
}

// collectors.herdr needs an absolute binary and exact OMP session stores;
// "~" expands, and the parsed policy carries both.
func TestParsePolicyValidatesHerdrCollector(t *testing.T) {
	paths := fixturePaths(t)
	policy, err := parse(t, paths, "roots:\n  - path: /repos\ncollectors:\n  herdr:\n    binary: /root/.local/bin/herdr\n    session_roots: [~/.omp/agent/sessions]\n")
	if err != nil {
		t.Fatalf("valid herdr collector refused: %v", err)
	}
	if h := policy.Collectors.Herdr; h == nil || h.Binary != "/root/.local/bin/herdr" || len(h.SessionRoots) != 1 || h.SessionRoots[0] != filepath.Join(paths.Home, ".omp", "agent", "sessions") {
		t.Fatalf("herdr collector = %+v", policy.Collectors.Herdr)
	}
	for document, field := range map[string]string{
		"    binary: herdr\n    session_roots: [/root/.omp/agent/sessions]\n":                                 "collectors.herdr.binary",
		"    binary: /bin/herdr\n    session_roots: []\n":                                                     "collectors.herdr.session_roots",
		"    binary: /bin/herdr\n    session_roots: [/root/.omp/agent]\n":                                     "collectors.herdr.session_roots[0]",
		"    binary: /bin/herdr\n    session_roots: [/root/.omp/agent/sessions, /root/.omp/agent/sessions]\n": "collectors.herdr.session_roots[1]",
	} {
		_, err := parse(t, paths, "roots:\n  - path: /repos\ncollectors:\n  herdr:\n"+document)
		if err == nil || !strings.Contains(err.Error(), field) {
			t.Errorf("%q: want an error for %s, got %v", document, field, err)
		}
	}
}

// collectors.docker_socket defaults to the standard socket, "~" expands, ""
// disables Docker evidence, and anything else must be an absolute path.
// Whitespace is part of the path: Docker is dialled at exactly that name.
func TestParsePolicyDockerSocket(t *testing.T) {
	paths := fixturePaths(t)
	for document, want := range map[string]string{
		"":                                     "/var/run/docker.sock",
		"collectors:\n  docker_socket: \"\"\n": "",
		"collectors:\n  docker_socket: ~/run/docker.sock\n":       filepath.Join(paths.Home, "run", "docker.sock"),
		"collectors:\n  docker_socket: \"/run/docker.sock \"\n":   "/run/docker.sock ",
		"collectors:\n  docker_socket: \"~/run/docker.sock\t\"\n": filepath.Join(paths.Home, "run", "docker.sock\t"),
	} {
		policy, err := parse(t, paths, "roots:\n  - path: /repos\n"+document)
		if err != nil {
			t.Fatalf("%q refused: %v", document, err)
		}
		if policy.Collectors.DockerSocket != want {
			t.Errorf("%q: docker_socket = %q, want %q", document, policy.Collectors.DockerSocket, want)
		}
	}
	for _, socket := range []string{"docker.sock", "run/docker.sock", "~docker/docker.sock", " /run/docker.sock", " "} {
		_, err := parse(t, paths, "roots:\n  - path: /repos\ncollectors:\n  docker_socket: \""+socket+"\"\n")
		if err == nil || !strings.Contains(err.Error(), "collectors.docker_socket") {
			t.Errorf("%q: want an error for collectors.docker_socket, got %v", socket, err)
		}
	}
}

// Review of #222: a symlinked alias of a session store resolves at load to
// the store it names, so it covers the real path, and two roots naming one
// store are refused.
func TestParsePolicyResolvesHerdrSessionRootAliases(t *testing.T) {
	paths := fixturePaths(t)
	store := filepath.Join(paths.Home, ".omp", "agent", "sessions")
	if err := os.MkdirAll(store, 0o700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(paths.Home, alias); err != nil {
		t.Fatal(err)
	}
	aliasRoot := filepath.Join(alias, ".omp", "agent", "sessions")
	policy, err := parse(t, paths, "roots:\n  - path: /repos\ncollectors:\n  herdr:\n    binary: /bin/herdr\n    session_roots: ["+aliasRoot+"]\n")
	if err != nil {
		t.Fatalf("aliased session root refused: %v", err)
	}
	resolved, err := filepath.EvalSymlinks(store)
	if err != nil {
		t.Fatal(err)
	}
	if h := policy.Collectors.Herdr; !h.Reaches(filepath.Join(resolved, "-proj", "s.jsonl"), false) || !h.Reaches(filepath.Join(aliasRoot, "-proj"), false) {
		t.Fatalf("aliased root does not cover both spellings: %+v", h.SessionRoots)
	}
	_, err = parse(t, paths, "roots:\n  - path: /repos\ncollectors:\n  herdr:\n    binary: /bin/herdr\n    session_roots: ["+aliasRoot+", "+resolved+"]\n")
	if err == nil || !strings.Contains(err.Error(), "collectors.herdr.session_roots[1]") {
		t.Fatalf("two spellings of one store not refused: %v", err)
	}
}

// Review of #226: a sessions root that is a symlink into a directory later
// moved away (quarantined) keeps its identity: the dangling link is followed
// to where it points, so the store keeps its identity.
func TestHerdrStoreThroughADanglingSymlinkKeepsItsIdentity(t *testing.T) {
	top := t.TempDir()
	build := filepath.Join(top, "build")
	link := filepath.Join(top, "home", ".omp", "agent", "sessions")
	if err := os.MkdirAll(filepath.Dir(link), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(build, "sessions"), link); err != nil {
		t.Fatal(err)
	}
	h := &HerdrCollector{Binary: "/bin/herdr", SessionRoots: []string{link}}
	real, err := filepath.EvalSymlinks(top)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := h.Stores()[0], filepath.Join(real, "build", "sessions"); got != want {
		t.Fatalf("store of a dangling sessions link = %q, want %q", got, want)
	}
}

// Review round 2 of #226, the reviewer's layout: home -> actual/home and
// home/.omp/agent/sessions -> ../../../build/sessions. The kernel reads the
// relative target against the resolved actual/home/.omp/agent, so the store
// is actual/build/sessions. Once actual/build is moved into quarantine the
// link dangles; the store must keep that identity, so the missing
// actual/build stays a real ancestor of it.
func TestHerdrRelativeDanglingTargetResolvesFromItsRealParent(t *testing.T) {
	top := t.TempDir()
	actual := filepath.Join(top, "actual")
	for _, dir := range []string{filepath.Join(actual, "home", ".omp", "agent"), filepath.Join(actual, "build", "sessions")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("actual/home", filepath.Join(top, "home")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../../build/sessions", filepath.Join(actual, "home", ".omp", "agent", "sessions")); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(top, "home", ".omp", "agent", "sessions")
	real, err := filepath.EvalSymlinks(actual)
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(real, "build", "sessions")
	if live := (&HerdrCollector{Binary: "/bin/herdr", SessionRoots: []string{root}}).Stores()[0]; live != want {
		t.Fatalf("live store = %q, want %q", live, want)
	}
	if err := os.RemoveAll(filepath.Join(actual, "build")); err != nil {
		t.Fatal(err)
	}
	h := &HerdrCollector{Binary: "/bin/herdr", SessionRoots: []string{root}}
	if got := h.Stores()[0]; got != want {
		t.Fatalf("store of the dangling link = %q, want %q", got, want)
	}
	if !h.Reaches(filepath.Join(real, "build"), true) {
		t.Fatal("the quarantined actual/build is no longer an ancestor of the store")
	}
	if h.Reaches(filepath.Join(top, "unrelated"), true) {
		t.Fatal("an unrelated directory reaches the store")
	}
}

// A sessions root whose resolution cannot be read as the filesystem would
// (here ".." after an absent component) has no known store: every path
// reaches one, so herdr must answer before anything moves.
func TestHerdrUnresolvableStoreFailsClosed(t *testing.T) {
	top := t.TempDir()
	agent := filepath.Join(top, "home", ".omp", "agent")
	if err := os.MkdirAll(agent, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../gone/../../build/sessions", filepath.Join(agent, "sessions")); err != nil {
		t.Fatal(err)
	}
	h := &HerdrCollector{Binary: "/bin/herdr", SessionRoots: []string{filepath.Join(agent, "sessions")}}
	if !h.Reaches(filepath.Join(top, "anything"), false) {
		t.Fatal("a store of unknown identity does not make every path reach it")
	}
}

func TestParsePolicyRefusesCacheTrimOverNeverEnter(t *testing.T) {
	paths := fixturePaths(t)
	for trim, bad := range map[string]bool{
		"kind: go-build, path: /cache/go, binary: /usr/bin/go, max_bytes: 1024":  true,
		"kind: cargo-target, path: /cache/go/held/target, max_bytes: 1024":       true,
		"kind: cargo-target, path_glob: \"/cache/g*\", max_bytes: 1024":          true,
		"kind: cargo-target, path_glob: \"/cache/*-target\", max_bytes: 1024":    false,
		"kind: go-build, path: /cache/go2, binary: /usr/bin/go, max_bytes: 1024": false,
	} {
		_, err := parse(t, paths, "version: 1\nroots:\n  - path: /repos\nprotect:\n  never_enter: [/cache/go/held]\nprevention:\n  cache_trims:\n    - {"+trim+"}\n")
		if refused := err != nil && strings.Contains(err.Error(), "never_enter"); refused != bad {
			t.Errorf("%s: refused %t (%v), want %t", trim, refused, err, bad)
		}
	}
}

// Every reader of protect.paths compares paths as spelled, so the real path of
// a directory listed through a symlink must be in it.
func TestParsePolicyProtectsRealPathOfNeverEnter(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	held := filepath.Join(root, "real", "held")
	if err := os.MkdirAll(held, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real", filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	listed := filepath.Join(root, "alias", "held")
	policy, err := parse(t, fixturePaths(t), "version: 1\nroots:\n  - path: /repos\nprotect:\n  never_enter: ["+listed+"]\n")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{listed, held} {
		if !slices.Contains(policy.Protect.Paths, path) {
			t.Errorf("%s is not a protected path", path)
		}
	}
}

func TestParsePolicyRefusesNeverEnterOverGitmootDatabase(t *testing.T) {
	_, err := parse(t, fixturePaths(t), "version: 1\nroots:\n  - path: /repos\ngitmoot:\n  home: /srv/gitmoot\n  database: /srv/gitmoot/db.sqlite\nprotect:\n  never_enter: [/srv/gitmoot]\n")
	if err == nil || !strings.Contains(err.Error(), "gitmoot.database") {
		t.Fatalf("err = %v, want a gitmoot.database refusal", err)
	}
}

func TestParsePolicyRefusesGitmootDatabaseHeldThroughLink(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "real"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real", filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][2]string{{"alias", "real"}, {"real", "alias"}} {
		_, err := parse(t, fixturePaths(t), "version: 1\nroots:\n  - path: /repos\ngitmoot:\n  home: "+filepath.Join(root, "home")+"\n  database: "+filepath.Join(root, c[1], "db.sqlite")+"\nprotect:\n  never_enter: ["+filepath.Join(root, c[0])+"]\n")
		if err == nil || !strings.Contains(err.Error(), "gitmoot.database") {
			t.Errorf("listed %s, database in %s: err = %v", c[0], c[1], err)
		}
	}
}

func TestParsePolicyRefusesWriteDirectoriesInNeverEnter(t *testing.T) {
	paths := fixturePaths(t)
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "held"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("held", filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	head := "version: 1\nroots:\n  - path: /repos\nprotect:\n  never_enter: ["
	for name, c := range map[string]struct{ document, want string }{
		"state":      {head + filepath.Dir(paths.StateDir) + "]\nretention:\n  quarantine_dir: " + filepath.Join(root, "open") + "\n", "state directory"},
		"quarantine": {head + filepath.Join(root, "held") + "]\nretention:\n  quarantine_dir: " + filepath.Join(root, "alias", "quarantine") + "\n", "retention.quarantine_dir"},
	} {
		if _, err := parse(t, paths, c.document); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	archive := filepath.Join(root, "alias", "archive")
	for _, c := range [][2]string{
		{"workspace_archives", "workspace_archives:\n" + strings.ReplaceAll(workspaceArchiveEntry("app", "/repos/app"), "/srv/archive", archive)},
		{"evidence_exports", "evidence_exports:\n  - path: /repos/export.tar\n    archive:\n      directory: " + archive + "\n"},
	} {
		_, err := parse(t, paths, head+filepath.Join(root, "held")+"]\n"+c[1])
		requireFieldError(t, err, c[0]+"[0].archive.directory", "lies in a protect.never_enter directory")
	}
	if _, err := parse(t, paths, head+filepath.Join(root, "held")+"]\n"); err != nil {
		t.Errorf("control: %v", err)
	}
}
