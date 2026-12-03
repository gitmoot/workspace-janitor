package collect

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/BurntSushi/toml"
	"github.com/gitmoot/workspace-janitor/internal/core"
	"gopkg.in/yaml.v3"
)

// Bounds for the small definition files the reference collectors parse.
const (
	maxUnitFileBytes = 256 << 10
	maxCronFileBytes = 256 << 10
	maxPM2DumpBytes  = 4 << 20
)

// gatherServiceReferences collects paths referenced by systemd units, cron
// tables, and PM2 process dumps.
//
// These collectors read configuration files, so they are deliberately
// narrow: only directives that name a path are interpreted. Environment
// directives and assignments are skipped without being read into evidence,
// because their values routinely hold credentials and are never needed to
// establish that a path is referenced.
func gatherServiceReferences(ctx context.Context, opts *Options) ([]Reference, core.CollectorReport) {
	report := core.CollectorReport{Name: CollectorServices, Status: core.CollectorRan}
	if !opts.Services {
		report.Status = core.CollectorSkipped
		report.Detail = "service collection disabled"
		return nil, report
	}
	sources := opts.ServiceSources
	if len(sources.SystemdDirs) == 0 && len(sources.CronPaths) == 0 && len(sources.PM2Dumps) == 0 && len(sources.ConfigFiles) == 0 && sources.GitmootPipelines == "" && len(sources.StagehandDirs) == 0 && sources.StagehandStateDir == "" {
		report.Status = core.CollectorSkipped
		report.Detail = "no service definition locations are configured"
		return nil, report
	}

	var refs []Reference
	for _, gather := range []func(context.Context, *Options, *core.CollectorReport) []Reference{
		gatherSystemd,
		gatherCron,
		gatherPM2,
		gatherConfigFiles,
		gatherGitmootPipelines,
		gatherStagehand,
	} {
		if err := ctx.Err(); err != nil {
			report.Status = core.CollectorPartial
			report.Detail = err.Error()
			return refs, report
		}
		refs = append(refs, gather(ctx, opts, &report)...)
	}

	report.Detail = appendDetail(
		fmt.Sprintf("inspected %d definition(s); %d unreadable", report.Visited, report.Unknowns),
		report.Detail)
	return refs, report
}

// A unit alias has no independent directives. Scan regular definitions first,
// then accept an alias only when a bounded, unchanged chain leads to a unit
// actually read from one of these opened definition roots (or to the exact
// systemd /dev/null mask). Never follow an alias to read arbitrary content.
func gatherSystemd(ctx context.Context, opts *Options, report *core.CollectorReport) []Reference {
	var sources []systemdDirectory
	defer func() {
		for _, source := range sources {
			_ = source.root.Close()
		}
	}()
	for _, dir := range opts.ServiceSources.SystemdDirs {
		if ctx.Err() != nil {
			return nil
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			if !os.IsNotExist(err) {
				noteUnreadable(report, fmt.Sprintf("could not open unit directory %s: %v", dir, err))
			}
			continue
		}
		listing, err := root.Open(".")
		if err != nil {
			_ = root.Close()
			noteUnreadable(report, fmt.Sprintf("could not list unit directory %s: %v", dir, err))
			continue
		}
		names, err := readDirNamesFromFile(listing, opts.Limits.MaxDirEntries)
		_ = listing.Close()
		if err != nil {
			_ = root.Close()
			noteUnreadable(report, fmt.Sprintf("could not list unit directory %s: %v", dir, err))
			continue
		}
		if names.bounded {
			noteUnreadable(report, fmt.Sprintf("listing of %s was truncated at %d entries", dir, opts.Limits.MaxDirEntries))
		}
		sources = append(sources, systemdDirectory{path: filepath.Clean(dir), root: root, names: names.names})
	}

	var refs []Reference
	scanned := make(map[unitLocation]os.FileInfo)
	aliases := make([]unitLocation, 0)
	aliasInfos := make(map[unitLocation]os.FileInfo)
	for i, source := range sources {
		for _, name := range source.names {
			if ctx.Err() != nil {
				return refs
			}
			if !strings.HasSuffix(name, ".service") {
				continue
			}
			unit := unitLocation{directory: i, name: name}
			info, err := source.root.Lstat(name)
			if err != nil {
				noteUnreadable(report, fmt.Sprintf("could not inspect %s: %v", filepath.Join(source.path, name), err))
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 {
				aliases = append(aliases, unit)
				aliasInfos[unit] = info
				continue
			}
			content, err := readSystemdUnit(source.root, name, info)
			if err != nil {
				noteUnreadable(report, fmt.Sprintf("could not read %s: %v", filepath.Join(source.path, name), err))
				continue
			}
			scanned[unit] = info
			report.Visited++
			refs = append(refs, systemdUnitReferences(name, content)...)
		}
	}
	for _, link := range aliases {
		if ctx.Err() != nil {
			return refs
		}
		if err := proveSystemdAlias(link, sources, scanned, aliasInfos); err != nil {
			noteUnreadable(report, fmt.Sprintf("unproven unit alias %s: %v",
				filepath.Join(sources[link.directory].path, link.name), err))
			continue
		}
		report.Visited++ // known alias/mask, never a second copy of its target's refs
	}
	return refs
}

type systemdDirectory struct {
	path  string
	root  *os.Root
	names []string
}

type unitLocation struct {
	directory int
	name      string
}

// The opened file, both observations of its directory entry, and its content
// must describe the same bounded regular inode. A swapped-in special file
// cannot block the reader or become a clean empty definition.
func readSystemdUnit(root *os.Root, name string, before os.FileInfo) (string, error) {
	if !before.Mode().IsRegular() {
		return "", fmt.Errorf("not a regular file (%s)", before.Mode().Type())
	}
	file, err := openSystemdUnit(root, name)
	if err != nil {
		return "", err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !sameUnitFile(before, opened) {
		return "", fmt.Errorf("unit changed before read")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxUnitFileBytes+1))
	if err != nil || int64(len(data)) > maxUnitFileBytes {
		return "", fmt.Errorf("unit read failed or exceeded %d bytes: %v", maxUnitFileBytes, err)
	}
	after, err := file.Stat()
	if err != nil || !sameUnitFile(opened, after) {
		return "", fmt.Errorf("unit changed during read")
	}
	entry, err := root.Lstat(name)
	if err != nil || !sameUnitFile(opened, entry) {
		return "", fmt.Errorf("unit changed after read")
	}
	return string(data), nil
}

const maxSystemdAliasHops = 8

func proveSystemdAlias(start unitLocation, sources []systemdDirectory,
	scanned, aliasInfos map[unitLocation]os.FileInfo) error {
	type step struct {
		unit   unitLocation
		info   os.FileInfo
		target string
	}
	steps := make([]step, 0, 2)
	seen := make(map[unitLocation]bool)
	current := start
	proven := false
	for range maxSystemdAliasHops {
		if seen[current] {
			return fmt.Errorf("alias loop")
		}
		seen[current] = true
		source := sources[current.directory]
		info, err := source.root.Lstat(current.name)
		if err != nil {
			return fmt.Errorf("alias target unavailable: %w", err)
		}
		if info.Mode().IsRegular() {
			known, ok := scanned[current]
			if !ok || !sameUnitFile(known, info) {
				return fmt.Errorf("target was not scanned or changed")
			}
			proven = true
			break
		}
		known, ok := aliasInfos[current]
		if !ok || info.Mode()&os.ModeSymlink == 0 || !sameUnitFile(known, info) {
			return fmt.Errorf("alias was not listed or changed")
		}
		target, err := source.root.Readlink(current.name)
		if err != nil {
			return fmt.Errorf("alias target unreadable: %w", err)
		}
		steps = append(steps, step{unit: current, info: info, target: target})
		if target == "/dev/null" {
			if !provenSystemdMask() {
				return fmt.Errorf("mask device is not proven")
			}
			proven = true
			break
		}
		next, ok := systemdAliasTarget(current, target, sources)
		if !ok {
			return fmt.Errorf("target escapes or is not a configured service definition")
		}
		current = next
	}
	if !proven {
		return fmt.Errorf("alias chain exceeds %d hops", maxSystemdAliasHops)
	}
	for _, link := range steps {
		source := sources[link.unit.directory]
		info, err := source.root.Lstat(link.unit.name)
		if err != nil || !sameUnitFile(link.info, info) {
			return fmt.Errorf("alias changed during proof")
		}
		target, err := source.root.Readlink(link.unit.name)
		if err != nil || target != link.target {
			return fmt.Errorf("alias changed during proof")
		}
	}
	if target, ok := scanned[current]; ok {
		info, err := sources[current.directory].root.Lstat(current.name)
		if err != nil || !sameUnitFile(target, info) {
			return fmt.Errorf("target changed during proof")
		}
	}
	return nil
}

func systemdAliasTarget(from unitLocation, target string, sources []systemdDirectory) (unitLocation, bool) {
	if target == "" || target != filepath.Clean(target) {
		return unitLocation{}, false
	}
	if !filepath.IsAbs(target) {
		if filepath.Base(target) != target || !strings.HasSuffix(target, ".service") {
			return unitLocation{}, false
		}
		return unitLocation{directory: from.directory, name: target}, true
	}
	if !strings.HasSuffix(target, ".service") {
		return unitLocation{}, false
	}
	for i, source := range sources {
		if filepath.Dir(target) == source.path {
			return unitLocation{directory: i, name: filepath.Base(target)}, true
		}
	}
	return unitLocation{}, false
}

// systemdUnitReferences extracts path-valued directives from a unit file.
func systemdUnitReferences(unit, content string) []Reference {
	var refs []Reference
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		switch key {
		case "WorkingDirectory":
			if path := firstAbsolutePath(value); path != "" {
				refs = append(refs, Reference{
					Path:       path,
					Source:     core.SourceService,
					Protection: core.ProtectServiceReference,
					Signal:     "systemd_working_directory",
					Detail:     fmt.Sprintf("systemd unit %s WorkingDirectory", unit),
				})
			}
		case "ExecStart", "ExecStartPre", "ExecStartPost", "ExecStop", "ExecReload":
			if path := firstAbsolutePath(value); path != "" {
				refs = append(refs, Reference{
					Path:       path,
					Source:     core.SourceService,
					Protection: core.ProtectServiceReference,
					Signal:     "systemd_exec",
					Detail:     fmt.Sprintf("systemd unit %s %s", unit, key),
				})
			}
		default:
			// Environment and EnvironmentFile intentionally fall here: their
			// values are never read.
		}
	}
	return refs
}

func gatherCron(ctx context.Context, opts *Options, report *core.CollectorReport) []Reference {
	var refs []Reference
	for _, target := range opts.ServiceSources.CronPaths {
		if ctx.Err() != nil {
			return refs
		}
		info, err := os.Stat(target)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			noteUnreadable(report, fmt.Sprintf("could not stat %s: %v", target, err))
			continue
		}
		files := []string{target}
		if info.IsDir() {
			names, err := readDirNamesBounded(target, opts.Limits.MaxDirEntries)
			if err != nil {
				noteUnreadable(report, fmt.Sprintf("could not list %s: %v", target, err))
				continue
			}
			if names.bounded {
				noteUnreadable(report, fmt.Sprintf("listing of %s was truncated at %d entries", target, opts.Limits.MaxDirEntries))
			}
			files = files[:0]
			for _, name := range names.names {
				files = append(files, filepath.Join(target, name))
			}
		}
		for _, file := range files {
			if ctx.Err() != nil {
				return refs
			}
			content, err := readFileBounded(file, maxCronFileBytes)
			if err != nil {
				noteUnreadable(report, fmt.Sprintf("could not read %s: %v", file, err))
				continue
			}
			report.Visited++
			refs = append(refs, cronReferences(file, content)...)
		}
	}
	return refs
}

// cronReferences extracts absolute paths from crontab command fields.
func cronReferences(file, content string) []Reference {
	var refs []Reference
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// A crontab assignment such as "SECRET=value" is an environment
		// value: skip the whole line rather than parsing it.
		if name, _, found := strings.Cut(line, "="); found && isEnvName(strings.TrimSpace(name)) {
			continue
		}
		for _, field := range strings.Fields(line) {
			if !strings.HasPrefix(field, "/") {
				continue
			}
			refs = append(refs, Reference{
				Path:       filepath.Clean(field),
				Source:     core.SourceScheduler,
				Protection: core.ProtectServiceReference,
				Signal:     "cron_command_path",
				Detail:     "cron entry in " + file,
			})
		}
	}
	return refs
}

// isEnvName reports whether token looks like a shell variable name, which
// makes the line an assignment rather than a schedule.
func isEnvName(token string) bool {
	if token == "" || strings.ContainsAny(token, " \t/") {
		return false
	}
	for i, r := range token {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r == '_':
		case r >= '0' && r <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

// pm2Dump is the subset of a PM2 dump this collector reads.
type pm2Dump []struct {
	Name   string `json:"name"`
	PM2Env struct {
		WorkingDir string `json:"pm_cwd"`
		ExecPath   string `json:"pm_exec_path"`
	} `json:"pm2_env"`
}

func gatherPM2(ctx context.Context, opts *Options, report *core.CollectorReport) []Reference {
	var refs []Reference
	for _, dump := range opts.ServiceSources.PM2Dumps {
		if ctx.Err() != nil {
			return refs
		}
		content, err := readFileBounded(dump, maxPM2DumpBytes)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			noteUnreadable(report, fmt.Sprintf("could not read %s: %v", dump, err))
			continue
		}
		report.Visited++
		var parsed pm2Dump
		if err := json.Unmarshal([]byte(content), &parsed); err != nil {
			noteUnreadable(report, fmt.Sprintf("could not parse %s: %v", dump, err))
			continue
		}
		for _, process := range parsed {
			for _, candidate := range []struct {
				path   string
				signal string
				label  string
			}{
				{process.PM2Env.WorkingDir, "pm2_cwd", "working directory"},
				{process.PM2Env.ExecPath, "pm2_exec", "executable"},
			} {
				if !filepath.IsAbs(candidate.path) {
					continue
				}
				refs = append(refs, Reference{
					Path:       filepath.Clean(candidate.path),
					Source:     core.SourceService,
					Protection: core.ProtectServiceReference,
					Signal:     candidate.signal,
					Detail:     fmt.Sprintf("pm2 process %q %s (%s)", process.Name, candidate.label, dump),
				})
			}
		}
	}
	return refs
}

// gatherConfigFiles reports every absolute path held in any string value of
// a configured configuration file. Files are decoded with a real parser
// (TOML, YAML or JSON by extension), so quoting, escapes and comments follow
// the format exactly; an unknown format or a file that does not parse is
// reported unreadable, which leaves this source unknown rather than empty.
// Only the path and the file become evidence, never other values.
func gatherConfigFiles(ctx context.Context, opts *Options, report *core.CollectorReport) []Reference {
	var refs []Reference
	for _, file := range opts.ServiceSources.ConfigFiles {
		if ctx.Err() != nil {
			return refs
		}
		content, err := readFileBounded(file, maxPM2DumpBytes)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			noteUnreadable(report, fmt.Sprintf("could not read %s: %v", file, err))
			continue
		}
		var doc any
		switch strings.ToLower(filepath.Ext(file)) {
		case ".toml":
			var table map[string]any
			_, err = toml.Decode(content, &table)
			doc = table
		case ".yaml", ".yml":
			// Every document of the stream; a bad later document fails
			// the whole file rather than being silently skipped.
			var docs []any
			decoder := yaml.NewDecoder(strings.NewReader(content))
			for {
				var one any
				if err = decoder.Decode(&one); err != nil {
					break
				}
				docs = append(docs, one)
			}
			if errors.Is(err, io.EOF) {
				err = nil
			}
			doc = docs
		case ".json":
			err = json.Unmarshal([]byte(content), &doc)
		default:
			err = errors.New("unsupported format; use .toml, .yaml, .yml or .json")
		}
		if err != nil {
			noteUnreadable(report, fmt.Sprintf("could not parse %s: %v", file, err))
			continue
		}
		report.Visited++
		walkConfigStrings(doc, func(value string) {
			if !filepath.IsAbs(value) {
				return
			}
			path := filepath.Clean(value)
			if path == "/" {
				return
			}
			refs = append(refs, Reference{
				Path:       path,
				Source:     core.SourceService,
				Protection: core.ProtectServiceReference,
				Signal:     "config_file_path",
				Detail:     "named in " + file,
			})
		})
	}
	return refs
}

// gatherGitmootPipelines reports every absolute path in the spec of an
// enabled Gitmoot pipeline (its commands, working directories and any other
// value). A scheduled pipeline runs from those paths whether or not anything
// else references them (live 2026-11-06: keephair-geo ran
// /root/keephair-pipelines/current/geo-collect.sh hourly and failed after
// that folder was archived as idle scratch). A missing database is skipped;
// one that cannot be read, or a spec that does not parse, leaves this source
// unknown, which refuses removals.
func gatherGitmootPipelines(ctx context.Context, opts *Options, report *core.CollectorReport) []Reference {
	path := opts.ServiceSources.GitmootPipelines
	if path == "" {
		return nil
	}
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		noteUnreadable(report, fmt.Sprintf("could not stat %s: %v", path, err))
		return nil
	}
	uri := (&url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro&_pragma=query_only(1)"}).String()
	db, err := sql.Open("sqlite", uri)
	if err != nil {
		noteUnreadable(report, fmt.Sprintf("could not open %s: %v", path, err))
		return nil
	}
	defer db.Close()
	// A Gitmoot schema without a pipelines table has no pipelines. Any
	// other read failure still leaves this source unknown.
	var tables int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'pipelines'`).Scan(&tables); err != nil {
		noteUnreadable(report, fmt.Sprintf("could not read Gitmoot schema: %v", err))
		return nil
	}
	if tables == 0 {
		return nil
	}
	rows, err := db.QueryContext(ctx, `SELECT name, spec_yaml FROM pipelines WHERE enabled != 0`)
	if err != nil {
		noteUnreadable(report, fmt.Sprintf("could not read Gitmoot pipelines: %v", err))
		return nil
	}
	defer rows.Close()
	var refs []Reference
	for rows.Next() {
		var name, spec string
		if err := rows.Scan(&name, &spec); err != nil {
			noteUnreadable(report, fmt.Sprintf("could not read a Gitmoot pipeline: %v", err))
			return refs
		}
		report.Visited++
		found, unresolved, err := specPathReferences(spec, "gitmoot_pipeline_path", "used by enabled Gitmoot pipeline "+name, nil, nil)
		if err != nil {
			noteUnreadable(report, fmt.Sprintf("could not parse Gitmoot pipeline %s: %v", name, err))
			continue
		}
		if len(unresolved) > 0 {
			noteUnreadable(report, fmt.Sprintf("Gitmoot pipeline %s uses paths that cannot be resolved: %s", name, strings.Join(unresolved, " ")))
		}
		refs = append(refs, found...)
	}
	if err := rows.Err(); err != nil {
		noteUnreadable(report, fmt.Sprintf("could not read Gitmoot pipelines: %v", err))
	}
	return refs
}

// stagehandRunPlaceholder stands for a stagehand run id while expanding
// $STAGEHAND_WORK. Like the integer it replaces, it holds no "/" or "..".
const stagehandRunPlaceholder = "STAGEHAND-RUN-ID"

// gatherStagehand reports every absolute path in each stagehand pipeline
// spec (*.yaml, *.yml) in the configured directories: commands, working
// directories, env and prompt files, and any other value. Disabled specs
// count too. A missing directory is skipped; one that cannot be listed, or
// a spec that cannot be read or parsed, leaves this source unknown, which
// refuses removals.
func gatherStagehand(ctx context.Context, opts *Options, report *core.CollectorReport) []Reference {
	var refs []Reference
	// Stagehand sets $STAGEHAND_WORK to <state>/runs/<run id>/work and
	// $STAGEHAND_RUN_ID to that run id, an integer it assigns. A placeholder
	// stands for it;
	// references through it are folded into <state>/runs. One outside that
	// directory protects its static prefix when that provably contains it.
	prefixes := newStagehandPrefixes(ctx, opts)
	var runtime map[string]string
	var runsDir string
	if state := opts.ServiceSources.StagehandStateDir; filepath.IsAbs(state) {
		runsDir = filepath.Join(state, "runs")
		runtime = map[string]string{
			"STAGEHAND_WORK":   runsDir + "/" + stagehandRunPlaceholder + "/work",
			"STAGEHAND_RUN_ID": stagehandRunPlaceholder,
		}
	}
	for _, dir := range opts.ServiceSources.StagehandDirs {
		if ctx.Err() != nil {
			return refs
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			noteUnreadable(report, fmt.Sprintf("could not list %s: %v", dir, err))
			continue
		}
		for _, entry := range entries {
			ext := strings.ToLower(filepath.Ext(entry.Name()))
			if entry.IsDir() || (ext != ".yaml" && ext != ".yml") {
				continue
			}
			file := filepath.Join(dir, entry.Name())
			content, err := readFileBounded(file, maxPM2DumpBytes)
			if err != nil {
				noteUnreadable(report, fmt.Sprintf("could not read %s: %v", file, err))
				continue
			}
			report.Visited++
			refs = append(refs, stagehandSpecRefs(content, "used by stagehand pipeline "+file, runtime, runsDir, dir, file, prefixes, report)...)
		}
	}
	refs = append(refs, gatherStagehandDatabase(ctx, opts, report, runtime, runsDir, prefixes)...)
	return refs
}

// gatherStagehandDatabase reads every pipeline registered in stagehand's
// database, enabled or not: its stored spec, and its source_dir (the
// directory it was added from). Pipelines can be added from anywhere, so the
// spec directory alone does not list them all. A missing database is
// skipped; one that cannot be read leaves this source unknown.
func gatherStagehandDatabase(ctx context.Context, opts *Options, report *core.CollectorReport, runtime map[string]string, runsDir string, prefixes *stagehandPrefixes) []Reference {
	state := opts.ServiceSources.StagehandStateDir
	if state == "" {
		return nil
	}
	if !filepath.IsAbs(state) {
		noteUnreadable(report, fmt.Sprintf("stagehand state directory %q is not absolute", state))
		return nil
	}
	path := filepath.Join(state, "stagehand.db")
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		noteUnreadable(report, fmt.Sprintf("could not stat %s: %v", path, err))
		return nil
	}
	uri := (&url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro&_pragma=query_only(1)"}).String()
	db, err := sql.Open("sqlite", uri)
	if err != nil {
		noteUnreadable(report, fmt.Sprintf("could not open %s: %v", path, err))
		return nil
	}
	defer db.Close()
	rows, err := db.QueryContext(ctx, `SELECT name, CAST(spec_yaml AS TEXT), COALESCE(source_dir, '') FROM pipelines`)
	if err != nil {
		noteUnreadable(report, fmt.Sprintf("could not read stagehand pipelines: %v", err))
		return nil
	}
	defer rows.Close()
	var refs []Reference
	for rows.Next() {
		var name, spec, source string
		if err := rows.Scan(&name, &spec, &source); err != nil {
			noteUnreadable(report, fmt.Sprintf("could not read a stagehand pipeline: %v", err))
			return refs
		}
		report.Visited++
		detail := "used by stagehand pipeline " + name
		if filepath.IsAbs(source) {
			refs = append(refs, Reference{Path: filepath.Clean(source), Source: core.SourceService, Protection: core.ProtectServiceReference, Signal: "stagehand_path", Detail: detail + " (source_dir)"})
		} else if source != "" {
			noteUnreadable(report, fmt.Sprintf("stagehand pipeline %s has a relative source_dir %q", name, source))
		}
		refs = append(refs, stagehandSpecRefs(spec, detail, runtime, runsDir, source, "stagehand pipeline "+name, prefixes, report)...)
	}
	if err := rows.Err(); err != nil {
		noteUnreadable(report, fmt.Sprintf("could not read stagehand pipelines: %v", err))
	}
	return refs
}

// specField classifies a spec field that specPathReferences must not read
// as shell text.
type specField int

const (
	// specLiteral fields name one file the caller resolves itself.
	specLiteral specField = iota + 1
	// specProse fields are text for a person or an agent, never run by a
	// shell: only literal absolute paths written in them count, and quotes,
	// backticks or $ in them are ordinary characters.
	specProse
)

// stagehandFields are the stagehand spec fields that are not shell text:
// the file fields stagehand resolves against the pipeline's source
// directory when relative, and an agent stage's prompt and a pipeline's
// description, which stagehand never runs (the prompt goes to the agent
// as written).
var stagehandFields = map[string]specField{
	"prompt_file": specLiteral, "env_file": specLiteral, "input_file": specLiteral, "schema_file": specLiteral,
	"prompt": specProse, "description": specProse,
}

// specFieldOf classifies the value of key in a map that sits under parent.
// An entry of an env map is an environment variable whatever its name, so
// it is never a literal or prose field.
func specFieldOf(fields map[string]specField, parent, key string) specField {
	if strings.EqualFold(parent, "env") || strings.EqualFold(parent, "environment") {
		return 0
	}
	return fields[strings.ToLower(key)]
}

// proseStop reports whether r may end a path component written in prose:
// any Unicode space, or a quote, backtick, bracket or punctuation mark.
// Each may also be part of a real name.
func proseStop(r rune) bool {
	return unicode.IsSpace(r) || strings.ContainsRune("`'\"()[]{}<>,;:!?.", r)
}

// proseStart reports whether r, the rune before a "/", lets a path start
// there: a stop rune or "=" (key=/path), but not a letter or digit, so
// TikTok/Reels names no path.
func proseStart(r rune) bool {
	return proseStop(r) || r == '='
}

// maxNameBytes is the longest file name (NAME_MAX): no real component is
// longer, which bounds the cuts tried for one component.
const maxNameBytes = 255

// prosePaths returns the absolute paths prose names, read as written: no
// expansion, so $, *, [ and backslashes are ordinary characters. A path
// starts at a "/" at the start of a line or after a stop rune or "=".
//
// A URL (scheme://..., or file:...) runs to the next space or URL
// delimiter (see proseURL): nothing in it is a local path, except a file
// URL with no host or localhost, which names its decoded path.
//
// A path that opens a Markdown code span or a quoted string is taken whole
// up to its closer, existing or not, and the scan resumes after the closer
// (see codeSpans and proseQuoted). Otherwise where each component ends is ambiguous
// (a name may hold spaces, quotes, brackets or dots), so the filesystem
// decides: component by component, the longest cut at a stop rune, or up
// to the next "/" or end of line, that names an existing entry is taken,
// and the path continues past a "/" only from a whole component. Once a
// component exists under no cut, its cuts (at most NAME_MAX bytes) are
// returned under the existing directory: they name nothing yet, so they
// protect only that directory.
func prosePaths(text string) []string {
	var paths []string
	for line := range strings.SplitSeq(text, "\n") {
		spans := codeSpans(line)
		for i := 0; i < len(line); i++ {
			if line[i] != '/' {
				continue
			}
			before, _ := utf8.DecodeLastRuneInString(line[:i])
			if i > 0 && !proseStart(before) {
				continue
			}
			if span, ok := spans[i]; ok {
				paths = append(paths, span.path)
				i = span.end - 1
				continue
			}
			if named, next, ok := proseURL(line, i); ok {
				paths = append(paths, named...)
				i = next - 1
				continue
			}
			if path, next, ok := proseQuoted(line, i); ok && strings.Trim(path, "/") != "" {
				paths = append(paths, path)
				i = next - 1
				continue
			}
			paths = append(paths, prosePathAt(line[i:])...)
		}
	}
	return paths
}

// proseURL reports whether the "/" at line[i] follows a URL scheme: any
// scheme followed by "//", or "file:". It returns the local path a
// hostless or localhost file URL names, decoded, without query or
// fragment, and the index just past the URL (see proseURLEnd). Within
// angle brackets the URL is taken as written; otherwise trailing sentence
// punctuation is dropped only when the path with it does not exist and the
// path without it does (with neither existing, both are returned).
func proseURL(line string, i int) ([]string, int, bool) {
	if i < 2 || line[i-1] != ':' {
		return nil, 0, false
	}
	start := i - 1
	for start > 0 && (isASCIIAlnum(line[start-1]) || strings.IndexByte("+-.", line[start-1]) >= 0) {
		start--
	}
	for start < i-1 && !isASCIIAlpha(line[start]) {
		start++
	}
	scheme := line[start : i-1]
	file := strings.EqualFold(scheme, "file")
	if scheme == "" || (!file && !strings.HasPrefix(line[i:], "//")) {
		return nil, 0, false
	}
	end, bounded := proseURLEnd(line, start, i)
	if !file {
		return nil, end, true
	}
	tokens := []string{line[start:end]}
	if !bounded {
		tokens = append(tokens, strings.TrimRight(line[start:end], ".,;:!?'*"))
	}
	var named []string
	for _, token := range tokens {
		u, err := url.Parse(token)
		if err != nil || (u.Host != "" && !strings.EqualFold(u.Host, "localhost")) || !strings.HasPrefix(u.Path, "/") || slices.Contains(named, u.Path) {
			continue
		}
		if _, err := os.Lstat(u.Path); err == nil || bounded {
			return []string{u.Path}, end, true
		}
		named = append(named, u.Path)
	}
	return named, end, true
}

// proseURLEnd returns where the URL whose scheme starts at line[start]
// ends, and whether its end is explicit. A URL right after "<" (a Markdown
// angle-bracket destination or autolink) ends at the next ">". Otherwise
// it ends at a space or one of <>"`], or at a ")" with no "(" open in the
// URL (a Markdown destination may hold balanced parentheses); a bracketed
// IPv6 authority ("//[::1]") is part of the URL.
func proseURLEnd(line string, start, i int) (int, bool) {
	if start > 0 && line[start-1] == '<' {
		if end := strings.IndexByte(line[i:], '>'); end >= 0 {
			return i + end, true
		}
	}
	j := i
	if strings.HasPrefix(line[i:], "//[") {
		if end := strings.IndexByte(line[i:], ']'); end >= 0 {
			j = i + end + 1
		}
	}
	depth := 0
	for ; j < len(line); j++ {
		switch c := line[j]; {
		case c == '(':
			depth++
		case c == ')':
			if depth == 0 {
				return j, false
			}
			depth--
		case c < utf8.RuneSelf && (unicode.IsSpace(rune(c)) || strings.IndexByte("<>\"`]", c) >= 0):
			return j, false
		case c >= utf8.RuneSelf:
			if r, _ := utf8.DecodeRuneInString(line[j:]); unicode.IsSpace(r) {
				return j, false
			}
		}
	}
	return len(line), false
}

func isASCIIAlpha(b byte) bool { return 'a' <= b && b <= 'z' || 'A' <= b && b <= 'Z' }

func isASCIIAlnum(b byte) bool { return isASCIIAlpha(b) || '0' <= b && b <= '9' }

// codeSpan is the path a Markdown code span holds and the index just past
// its closing backtick run.
type codeSpan struct {
	path string
	end  int
}

// codeSpans pairs the backtick runs of line as Markdown does: a run of n
// backticks opens a span that the next run of exactly n closes (runs of
// other lengths inside are content); with no such run it is literal text.
// Content that starts and ends with a space, and is not only spaces, drops
// one space on each side. It returns the spans whose content is an
// absolute path, keyed by the index of that path's leading "/". Runs are
// indexed by length, so pairing costs O(r log r) for r runs.
func codeSpans(line string) map[int]codeSpan {
	first := strings.IndexByte(line, '`')
	if first < 0 {
		return nil
	}
	var starts, widths []int
	byWidth := map[int][]int{}
	for j := first; ; {
		width := len(line[j:]) - len(strings.TrimLeft(line[j:], "`"))
		starts, widths = append(starts, j), append(widths, width)
		byWidth[width] = append(byWidth[width], j)
		next := strings.IndexByte(line[j+width:], '`')
		if next < 0 {
			break
		}
		j += width + next
	}
	var spans map[int]codeSpan
	for r := 0; r < len(starts); {
		open, n := starts[r], widths[r]
		if escapes := open - len(strings.TrimRight(line[:open], `\`)); escapes%2 == 1 {
			open, n = open+1, n-1 // a backslash-escaped backtick is literal
		}
		same := byWidth[n]
		k, _ := slices.BinarySearch(same, open+n)
		if n == 0 || k == len(same) {
			r++
			continue
		}
		closer := same[k]
		content, at := line[open+n:closer], open+n
		if len(content) >= 2 && content[0] == ' ' && content[len(content)-1] == ' ' && strings.Trim(content, " ") != "" {
			content, at = content[1:len(content)-1], at+1
		}
		if strings.HasPrefix(content, "/") && strings.Trim(content, "/") != "" {
			if spans == nil {
				spans = map[int]codeSpan{}
			}
			spans[at] = codeSpan{path: content, end: closer + n}
		}
		r, _ = slices.BinarySearch(starts, closer+n)
	}
	return spans
}

// proseQuoted reads the path at line[i] when it opens a quoted string: the
// path, the index just past the closing quote, and whether one was found.
// The opening quote must not follow a letter or digit, so an apostrophe
// inside a name opens nothing. The string closes at the next same quote
// unless a letter, digit, "/" or another quote follows it; only that first
// candidate is tried, so each opener costs at most the distance to it.
func proseQuoted(line string, i int) (string, int, bool) {
	if i == 0 || (line[i-1] != '"' && line[i-1] != '\'') {
		return "", 0, false
	}
	quote := line[i-1]
	if r, _ := utf8.DecodeLastRuneInString(line[:i-1]); i > 1 && (unicode.IsLetter(r) || unicode.IsDigit(r)) {
		return "", 0, false
	}
	j := strings.IndexByte(line[i:], quote)
	if j < 0 {
		return "", 0, false
	}
	j += i
	after, _ := utf8.DecodeRuneInString(line[j+1:])
	if j+1 < len(line) && (unicode.IsLetter(after) || unicode.IsDigit(after) || strings.ContainsRune("/\"'`", after)) {
		return "", 0, false
	}
	return line[i:j], j + 1, true
}

// prosePathAt reads the unquoted path that starts at the "/" opening line
// (see prosePaths). Repeated separators are one, as for the kernel.
func prosePathAt(line string) []string {
	dir := ""
	for strings.HasPrefix(line, "/") {
		segment := line[1:]
		if end := strings.IndexByte(segment, '/'); end >= 0 {
			segment = segment[:end]
		}
		if segment == "" {
			line = line[1:]
			continue
		}
		var cuts []int
		for j, r := range segment {
			if j > maxNameBytes {
				break
			}
			if j > 0 && proseStop(r) {
				cuts = append(cuts, j)
			}
		}
		if len(segment) <= maxNameBytes {
			cuts = append(cuts, len(segment))
		}
		chosen := -1
		for k := len(cuts) - 1; k >= 0; k-- {
			if _, err := os.Lstat(dir + "/" + segment[:cuts[k]]); err == nil {
				chosen = cuts[k]
				break
			}
		}
		if chosen < 0 {
			var paths []string
			for _, cut := range cuts {
				paths = append(paths, dir+"/"+segment[:cut])
			}
			if dir != "" {
				paths = append(paths, dir)
			}
			return paths
		}
		dir += "/" + segment[:chosen]
		if chosen < len(segment) {
			break
		}
		line = line[1+chosen:]
	}
	if dir == "" {
		return nil
	}
	return []string{dir}
}

// stagehandSpecRefs extracts the references of one stagehand spec and folds
// run-directory paths into <state>/runs (see gatherStagehand). A relative
// file field (prompt_file, env_file, ...) is resolved against source, the
// directory stagehand resolves it against; without an absolute source it is
// unresolved. label names the spec in unreadable notes.
func stagehandSpecRefs(spec, detail string, runtime map[string]string, runsDir, source, label string, prefixes *stagehandPrefixes, report *core.CollectorReport) []Reference {
	var refs []Reference
	var docs []any
	decoder := yaml.NewDecoder(strings.NewReader(spec))
	for {
		var one any
		if err := decoder.Decode(&one); err != nil {
			break
		}
		docs = append(docs, one)
	}
	// Stagehand reads these fields literally: no shell or variable
	// expansion, so $, ` and a leading ~ are ordinary characters here.
	walkConfigKeyedStrings(docs, "", "", func(parent, key, value string, _ bool) {
		if specFieldOf(stagehandFields, parent, key) != specLiteral || value == "" {
			return
		}
		if filepath.IsAbs(value) {
			refs = append(refs, Reference{Path: filepath.Clean(value), Source: core.SourceService, Protection: core.ProtectServiceReference, Signal: "stagehand_path", Detail: detail + " (" + key + ")"})
			return
		}
		if !filepath.IsAbs(source) {
			noteUnreadable(report, fmt.Sprintf("%s: relative %s %q has no absolute source directory", label, key, value))
			return
		}
		refs = append(refs, Reference{Path: filepath.Join(source, value), Source: core.SourceService, Protection: core.ProtectServiceReference, Signal: "stagehand_path", Detail: detail + " (" + key + ")"})
	})
	found, unresolved, err := specPathReferences(spec, "stagehand_path", detail, runtime, stagehandFields)
	if err != nil {
		noteUnreadable(report, fmt.Sprintf("could not parse %s: %v", label, err))
		return refs
	}
	if len(unresolved) > 0 {
		noteUnreadable(report, fmt.Sprintf("%s uses paths that cannot be resolved: %s", label, strings.Join(unresolved, " ")))
	}
	for _, ref := range found {
		if ref.literal || !strings.Contains(ref.Path, stagehandRunPlaceholder) {
			refs = append(refs, ref)
			continue
		}
		// filepath.Clean has already applied any literal "..": a path
		// that left <state>/runs is protected by its static prefix, the
		// directory above its first run-dependent component, only when
		// that prefix provably contains it (see stagehandPrefixes.check).
		if !core.PathWithin(ref.Path, runsDir) {
			prefix, why := prefixes.check(ref.unclean, ref.Path)
			if why != "" {
				noteUnreadable(report, fmt.Sprintf("%s builds a path outside its run directory: %s (%s)", label, ref.Path, why))
				continue
			}
			ref.Detail += fmt.Sprintf(" (%s writes run-dependent %s)", ref.specKey, ref.Path)
			ref.Path, ref.Subtree = prefix, true
			refs = append(refs, ref)
			continue
		}
		ref.Path, ref.Subtree = runsDir, true
		refs = append(refs, ref)
	}
	return refs
}

// stagehandPrefixes decides, once per prefix in one collection, whether a
// run-dependent stagehand path outside <state>/runs is bounded by its
// static prefix (see check).
type stagehandPrefixes struct {
	ctx    context.Context
	roots  []string
	limits Limits
	// observed are every root entries may be observed through in this
	// run or by a policy category (see aliased).
	observed []string
	// seen caches each prefix's verdict: "" proven, else why not.
	seen map[string]string
}

func newStagehandPrefixes(ctx context.Context, opts *Options) *stagehandPrefixes {
	observed := append(append([]string(nil), opts.ServiceSources.InventoryRoots...), opts.ServiceSources.ObservedRoots...)
	for _, root := range opts.Roots {
		observed = append(observed, root.Path)
	}
	return &stagehandPrefixes{ctx: ctx, roots: opts.ServiceSources.InventoryRoots, limits: opts.Limits, observed: observed, seen: map[string]string{}}
}

// aliased refuses a proven prefix (which is its own real path) when a
// root related to it, one above or below it once resolved, is spelled
// through a symlink. Entries under such a root spell the prefix's
// directories differently, so a subtree reference on the prefix would not
// match them.
func (s *stagehandPrefixes) aliased(prefix string) string {
	for _, root := range s.observed {
		clean := filepath.Clean(root)
		if !filepath.IsAbs(clean) {
			return "root " + root + " is not absolute"
		}
		resolved, err := resolveExisting(clean)
		if err != nil {
			return fmt.Sprintf("could not resolve root %s: %v", root, err)
		}
		if resolved != clean && (core.PathWithin(resolved, prefix) || core.PathWithin(prefix, resolved)) {
			return "root " + root + " reaches its static prefix through a symlink (it resolves to " + resolved + ")"
		}
	}
	return ""
}

// resolveExisting resolves the symlinks of path's longest existing
// ancestor and appends the components that do not exist yet.
func resolveExisting(path string) (string, error) {
	missing := ""
	for p := path; ; p = filepath.Dir(p) {
		resolved, err := filepath.EvalSymlinks(p)
		if err == nil {
			return filepath.Join(resolved, missing), nil
		}
		if !os.IsNotExist(err) || p == filepath.Dir(p) {
			return "", err
		}
		missing = filepath.Join(filepath.Base(p), missing)
	}
}

// check returns the static prefix of path, the directory above its first
// run-dependent component, when protecting that prefix as a subtree is
// complete evidence for every run's path. Otherwise it returns why not.
//
// The prefix must be absolute, clean, not a filesystem root, and neither
// an inventory root nor an ancestor of one (protecting it would freeze
// everything the janitor manages). Containment must also be proven on
// disk: the run-dependent component may name any entry below the prefix,
// so a symlink on the prefix path or anywhere below it could send the
// real target elsewhere. A path that is unclean (spelled with a "." or ".."
// component before or during expansion, or not clean once expanded) fails:
// a ".." after a symlink resolves through the symlink's target, not
// lexically. An existing prefix must resolve to itself and a
// bounded walk must find no symlink below it. A prefix that does not exist
// yet redirects nothing: its nearest existing ancestor must resolve to
// itself and must not be an inventory root or an ancestor of one. Finally
// no root related to the prefix may be spelled through a symlink.
func (s *stagehandPrefixes) check(unclean bool, path string) (string, string) {
	if unclean {
		// filepath.Clean folds "x/.." lexically, but the kernel follows x
		// first: a symlink at x sends the real path elsewhere.
		return "", "it is not spelled as a clean path"
	}
	if s == nil {
		return "", "its containment cannot be checked"
	}
	parts := strings.Split(path, "/")
	cut := -1
	for i, part := range parts {
		if strings.Contains(part, stagehandRunPlaceholder) || strings.ContainsAny(part, "$`") {
			cut = i
			break
		}
	}
	prefix := ""
	if filepath.IsAbs(path) && cut >= 1 {
		prefix = strings.Join(parts[:cut], "/")
	}
	if prefix == "" || prefix != filepath.Clean(prefix) || prefix == "/" {
		return "", "it has no static prefix below the filesystem root"
	}
	if why, ok := s.seen[prefix]; ok {
		return prefix, why
	}
	why := s.prove(prefix)
	if why == "" {
		why = s.aliased(prefix)
	}
	s.seen[prefix] = why
	return prefix, why
}

// broad reports whether protecting dir would protect an inventory root.
func (s *stagehandPrefixes) broad(dir string) bool {
	if len(s.roots) == 0 {
		return true
	}
	for _, root := range s.roots {
		if !filepath.IsAbs(root) || core.PathWithin(filepath.Clean(root), dir) {
			return true
		}
	}
	return false
}

func (s *stagehandPrefixes) prove(prefix string) string {
	if s.broad(prefix) {
		return "its static prefix " + prefix + " is an inventory root or an ancestor of one"
	}
	info, err := os.Lstat(prefix)
	if os.IsNotExist(err) {
		existing := filepath.Dir(prefix)
		for {
			if _, err := os.Lstat(existing); err == nil {
				break
			} else if !os.IsNotExist(err) {
				return fmt.Sprintf("could not stat %s: %v", existing, err)
			}
			existing = filepath.Dir(existing)
		}
		if resolved, err := filepath.EvalSymlinks(existing); err != nil || resolved != existing {
			return "the nearest existing ancestor " + existing + " of its static prefix is reached through a symlink"
		}
		if s.broad(existing) {
			return "its static prefix " + prefix + " does not exist and its nearest existing ancestor " + existing + " is an inventory root or an ancestor of one"
		}
		return ""
	}
	if err != nil {
		return fmt.Sprintf("could not stat %s: %v", prefix, err)
	}
	if !info.IsDir() {
		return "its static prefix " + prefix + " is not a directory"
	}
	if resolved, err := filepath.EvalSymlinks(prefix); err != nil || resolved != prefix {
		return "its static prefix " + prefix + " is reached through a symlink"
	}
	return s.walk(prefix)
}

// walk proves that no symlink lies below dir, within the deep-size entry
// and depth budgets and the command timeout. Running out of any budget, or
// any read error, is not proof.
func (s *stagehandPrefixes) walk(dir string) string {
	budget, maxDepth := s.limits.DeepSizeMaxEntries, s.limits.DeepSizeMaxDepth
	if budget <= 0 || maxDepth <= 0 {
		return "no walk budget is configured to prove " + dir + " holds no symlink"
	}
	ctx := s.ctx
	if s.limits.CommandTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.limits.CommandTimeout)
		defer cancel()
	}
	type level struct {
		path  string
		depth int
	}
	queue := []level{{dir, 0}}
	for len(queue) > 0 {
		next := queue[0]
		queue = queue[1:]
		if problem := readDirBudgeted(ctx, next.path, &budget, func(entry os.DirEntry) string {
			path := filepath.Join(next.path, entry.Name())
			if entry.Type()&os.ModeSymlink != 0 {
				return "the symlink " + path + " lies below its static prefix"
			}
			if entry.IsDir() {
				if next.depth+1 >= maxDepth {
					return "checking " + dir + " for symlinks ran past the depth budget"
				}
				queue = append(queue, level{path, next.depth + 1})
			}
			return ""
		}); problem != "" {
			if problem == errBudgetSpent {
				return "checking " + dir + " for symlinks ran past the entry budget"
			}
			return problem
		}
	}
	return ""
}

// errBudgetSpent is readDirBudgeted's report of an exhausted entry budget.
const errBudgetSpent = "entry budget spent"

// maxDirBatch caps one directory read, so ctx is checked between batches.
const maxDirBatch = 256

// readDirBudgeted calls visit for the entries of dir, unsorted, reading
// them in batches of at most the remaining *budget + 1 (and maxDirBatch),
// so a huge directory is never read whole: it stops as soon as the budget
// is spent (errBudgetSpent), visit reports a problem, ctx ends, or a read
// fails. Each visited entry spends one unit of *budget.
func readDirBudgeted(ctx context.Context, dir string, budget *int, visit func(os.DirEntry) string) string {
	f, err := os.Open(dir)
	if err != nil {
		return fmt.Sprintf("could not check %s for symlinks: %v", dir, err)
	}
	defer f.Close()
	for {
		if err := ctx.Err(); err != nil {
			return fmt.Sprintf("could not finish checking %s for symlinks: %v", dir, err)
		}
		batch, err := f.ReadDir(min(*budget+1, maxDirBatch))
		for _, entry := range batch {
			if *budget--; *budget < 0 {
				return errBudgetSpent
			}
			if problem := visit(entry); problem != "" {
				return problem
			}
		}
		switch {
		case errors.Is(err, io.EOF):
			return ""
		case err != nil:
			return fmt.Sprintf("could not check %s for symlinks: %v", dir, err)
		}
	}
}

// specPathReferences parses a pipeline spec (YAML, every document) and
// returns a blocking service reference for each path it names.
//
//   - A string value that is itself an absolute path counts whole, spaces
//     included.
//   - Otherwise the value is split into shell words (quotes and backslashes
//     honoured; whitespace and ; & | < > ( ) separate words). A quoted word
//     that is itself a command (sh -c '...') is split again.
//   - Variables are expanded from what the spec states: NAME=value words
//     anywhere in it, string entries of YAML maps (env: blocks), and
//     ${NAME:-default} fallbacks. HOME is the janitor's own HOME: pipelines
//     on this host run as the same user. runtime adds variables the runner
//     itself sets.
//   - Each expanded word counts, as does the value after every = and each
//     :-separated part of it.
//   - A word still holding an unresolved expansion ($x, $(...), `...`) and a
//     / is a path whose location is unknown: the value may hold anything,
//     "..", included. It is returned as unresolved, and the caller must
//     treat the whole source as unknown.
//
// fields names fields that are not shell text: specLiteral fields the
// caller resolves itself, literally, and specProse fields, whose literal
// absolute paths count but which never set a variable or leave a path
// unresolved.
func specPathReferences(spec, signal, detail string, runtime map[string]string, fields map[string]specField) ([]Reference, []string, error) {
	var docs []any
	decoder := yaml.NewDecoder(strings.NewReader(spec))
	var err error
	for {
		var one any
		if err = decoder.Decode(&one); err != nil {
			break
		}
		docs = append(docs, one)
	}
	if !errors.Is(err, io.EOF) {
		return nil, nil, err
	}
	vars := map[string][]string{}
	// A variable with more values than this is not expanded at all: words
	// using it are then unresolved and protected conservatively, never
	// expanded from a silently truncated list.
	const maxValues = 8
	setVar := func(name, value string) {
		if !shellName.MatchString(name) || slices.Contains(vars[name], value) {
			return
		}
		if values, seen := vars[name]; seen && values == nil {
			return // already too many
		}
		if len(vars[name]) >= maxValues {
			vars[name] = nil
			return
		}
		vars[name] = append(vars[name], value)
	}
	if home := os.Getenv("HOME"); filepath.IsAbs(home) {
		setVar("HOME", home)
	}
	for name, value := range runtime {
		setVar(name, value)
	}
	// One classification gate for both discovery rules: a prose string
	// never sets a variable, either as a map entry (NAME: value) or through
	// a NAME=value word in it.
	walkConfigKeyedStrings(docs, "", "", func(parent, key, value string, entry bool) {
		if specFieldOf(fields, parent, key) == specProse {
			return
		}
		if entry {
			setVar(key, value)
		}
		forEachWord(value, 0, func(word string) {
			if name, val, ok := strings.Cut(word, "="); ok {
				setVar(name, val)
			}
		})
	})
	var refs []Reference
	var unresolved []string
	var currentKey string
	// currentDotted marks every path of the word being considered whose
	// spelling, before any expansion or in a substituted value, has a "."
	// or ".." component.
	var currentDotted bool
	// emit records one reference. A literal path, written as is in prose,
	// is never run-dependent or unclean, however spelled.
	emit := func(path string, literal bool) {
		if p := filepath.Clean(path); filepath.IsAbs(p) && p != "/" {
			refs = append(refs, Reference{Path: p, Source: core.SourceService, Protection: core.ProtectServiceReference, Signal: signal, Detail: detail, specKey: currentKey,
				unclean: !literal && (currentDotted || path != p), literal: literal})
		}
	}
	// add applies the shell's pathname expansions to one candidate: braces,
	// a leading ~, then globs against the filesystem as it is now. A pattern
	// that cannot be expanded safely is unresolved.
	add := func(candidate string) {
		paths, ok := expandPathname(candidate)
		if !ok {
			unresolved = append(unresolved, candidate)
			return
		}
		for _, path := range paths {
			emit(path, false)
		}
	}
	consider := func(word string) {
		expansions, dotted := expandWord(word, vars)
		currentDotted = dotted || hasDotComponent(word)
		for _, expanded := range expansions {
			// An expansion still present may hold any value, including "..",
			// so no part of the word bounds where it points: unresolved.
			if unresolvedExpansion.MatchString(expanded) {
				if strings.Contains(expanded, "/") {
					unresolved = append(unresolved, word)
				}
				continue
			}
			add(expanded)
			rest := expanded
			for {
				_, after, ok := strings.Cut(rest, "=")
				if !ok {
					break
				}
				add(after)
				for _, part := range strings.Split(after, ":") {
					add(part)
				}
				rest = after
			}
		}
	}
	// A path field's whole value is one path and may contain spaces
	// (cwd: /a b). A command field is shell text: only its words count, or a
	// whole command line would be read as one long path.
	walkConfigKeyedStrings(docs, "", "", func(parent, key, value string, _ bool) {
		currentKey = key
		switch specFieldOf(fields, parent, key) {
		case specLiteral:
			return
		case specProse:
			for _, path := range prosePaths(value) {
				emit(path, true)
			}
			return
		}
		if whole := strings.TrimSpace(value); !commandKeys[strings.ToLower(key)] && strings.HasPrefix(whole, "/") && !strings.Contains(whole, "\n") {
			consider(whole)
		}
		forEachWord(value, 0, consider)
	})
	return refs, unresolved, nil
}

var (
	shellName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	// shellParam matches ${NAME}, ${NAME:-default}, ${NAME-default},
	// ${NAME:=default} and $NAME.
	shellParam = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?[-=]([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)`)
	// unresolvedExpansion is anything a shell would still expand.
	unresolvedExpansion = regexp.MustCompile("\\$|`")
)

// forEachWord calls visit with every shell word of text, splitting quoted
// words that are themselves commands again, a few levels deep.
func forEachWord(text string, depth int, visit func(string)) {
	for _, word := range shellWords(text) {
		visit(word)
		if depth < 3 && strings.ContainsAny(word, " \t\n;&|<>()") {
			forEachWord(word, depth+1, visit)
		}
	}
}

// expandPathname performs, for one word, the pathname expansions a shell
// applies after parameter expansion: brace expansion ({a,b}), tilde
// expansion (~, ~/..., ~user/...). Quoting is gone by this point, so the
// literal word is always kept as well: a quoted '/a/{b,c}' names itself. It
// reports false when a form cannot be expanded faithfully: nested or
// oversized braces, ~+ and ~-, an unknown user, or any glob character
// (* ? [) left after brace and tilde expansion. The caller treats that word
// as unresolved.
func expandPathname(word string) ([]string, bool) {
	const maxPaths = 64
	// Only a word that can become an absolute path is a candidate: one that
	// starts with /, ~, or a brace group holding a /. Other words (options,
	// JSON-like text, relative names) are left alone.
	if !strings.HasPrefix(word, "/") && !strings.HasPrefix(word, "~") &&
		!(strings.HasPrefix(word, "{") && strings.Contains(word, "/")) {
		return nil, true
	}
	var out []string
	if filepath.IsAbs(word) {
		out = append(out, word)
	}
	words, ok := expandBraces(word, maxPaths)
	if !ok {
		return nil, false
	}
	for _, w := range words {
		if strings.HasPrefix(w, "~") {
			name, rest, _ := strings.Cut(w[1:], "/")
			var home string
			switch name {
			case "":
				home = os.Getenv("HOME")
			case "+", "-":
				return nil, false
			default:
				account, err := user.Lookup(name)
				if err != nil {
					return nil, false
				}
				home = account.HomeDir
			}
			if !filepath.IsAbs(home) {
				return nil, false
			}
			// Concatenated, not joined: filepath.Join would clean away a
			// ".." that the containment check must see.
			w = home
			if rest != "" {
				w += "/" + rest
			}
		}
		if !filepath.IsAbs(w) {
			continue
		}
		// Shell globbing depends on locale, quoting and options that the
		// spec does not record, and Go's matcher differs from it in ways
		// that are easy to miss. A glob is therefore never resolved: the
		// word is unresolved, which blocks removals.
		if strings.ContainsAny(w, "*?[") {
			return nil, false
		}
		if w != word {
			out = append(out, w)
		}
	}
	return out, true
}

// expandBraces expands one level of {a,b,...} groups, innermost-free: a
// nested group, an unbalanced brace, or more than limit results reports
// false. A {..} range or a group without a comma is left literal, as in
// sh; bash range expansion ({1..3}) is reported false.
func expandBraces(word string, limit int) ([]string, bool) {
	results := []string{word}
	for round := 0; round < 8; round++ {
		changed := false
		var next []string
		for _, w := range results {
			open := strings.IndexByte(w, '{')
			if open < 0 {
				next = append(next, w)
				continue
			}
			end := strings.IndexByte(w[open:], '}')
			if end < 0 {
				return nil, false
			}
			end += open
			body := w[open+1 : end]
			if strings.ContainsRune(body, '{') {
				return nil, false
			}
			if strings.Contains(body, "..") {
				return nil, false
			}
			if !strings.Contains(body, ",") {
				// Not a brace group; keep it literal and look past it.
				rest, ok := expandBraces(w[end+1:], limit)
				if !ok {
					return nil, false
				}
				for _, r := range rest {
					next = append(next, w[:end+1]+r)
				}
				continue
			}
			changed = true
			for _, alt := range strings.Split(body, ",") {
				next = append(next, w[:open]+alt+w[end+1:])
			}
			if len(next) > limit {
				return nil, false
			}
		}
		results = next
		if !changed {
			return results, true
		}
	}
	return nil, false
}

// expandWord returns word with every expansion of a known variable replaced
// by each of its values. A ${NAME:-default} fallback is always one of the
// candidates, set or not. An unknown expansion, a variable recorded with too
// many values (nil in vars), or a word whose expansions would exceed 16 is
// returned unexpanded, for the caller to treat as unresolved: candidates are
// never silently dropped. Values are substituted by plain concatenation;
// dotted reports whether any substituted value has a "." or ".."
// component.
func expandWord(word string, vars map[string][]string) ([]string, bool) {
	const maxResults = 16
	dotted := false
	results := []string{word}
	for round := 0; round < 4; round++ {
		changed := false
		var next []string
		for _, current := range results {
			loc := shellParam.FindStringSubmatchIndex(current)
			if loc == nil {
				next = append(next, current)
				continue
			}
			name := ""
			if loc[2] >= 0 {
				name = current[loc[2]:loc[3]]
			} else {
				name = current[loc[6]:loc[7]]
			}
			known, recorded := vars[name]
			if recorded && known == nil {
				return []string{word}, dotted
			}
			// A written fallback is always a candidate as well: POSIX uses it
			// when NAME is unset and, for :- and :=, when NAME is empty, and
			// the spec cannot tell us which applies at run time.
			values := slices.Clone(known)
			if loc[4] >= 0 {
				if fallback := current[loc[4]:loc[5]]; !slices.Contains(values, fallback) {
					values = append(values, fallback)
				}
			}
			if len(values) == 0 {
				next = append(next, current)
				continue
			}
			if len(next)+len(values) > maxResults {
				return []string{word}, dotted
			}
			changed = true
			for _, value := range values {
				dotted = dotted || hasDotComponent(value)
				next = append(next, current[:loc[0]]+value+current[loc[1]:])
			}
		}
		results = next
		if !changed {
			break
		}
	}
	return results, dotted
}

// hasDotComponent reports whether s, split on "/", has a "." or ".."
// component. filepath.Clean folds those lexically, but the kernel resolves
// ".." through a symlink's target, so a cleaned path no longer says where
// such a path points.
func hasDotComponent(s string) bool {
	for _, part := range strings.Split(s, "/") {
		if part == "." || part == ".." {
			return true
		}
	}
	return false
}

// commandKeys name spec fields whose values are shell commands.
var commandKeys = map[string]bool{
	"cmd": true, "command": true, "commands": true, "run": true, "script": true,
	"shell": true, "sh": true, "bash": true, "exec": true, "entrypoint": true, "args": true,
}

// walkConfigKeyedStrings calls visit with every string value (and map key)
// in a decoded configuration document, the map key it sits under, and the
// key its map sits under (parent); list items inherit their list's keys.
// entry is true for a string that is itself a map entry's value, not a list
// item or a map key.
func walkConfigKeyedStrings(node any, parent, key string, visit func(parent, key, value string, entry bool)) {
	switch value := node.(type) {
	case string:
		visit(parent, key, value, false)
	case map[string]any:
		for name, child := range value {
			visit(key, "", name, false)
			if text, ok := child.(string); ok {
				visit(key, name, text, true)
				continue
			}
			walkConfigKeyedStrings(child, key, name, visit)
		}
	case map[any]any:
		for name, child := range value {
			text, isText := name.(string)
			walkConfigKeyedStrings(name, key, "", visit)
			if childText, ok := child.(string); ok && isText {
				visit(key, text, childText, true)
				continue
			}
			walkConfigKeyedStrings(child, key, text, visit)
		}
	case []any:
		for _, child := range value {
			walkConfigKeyedStrings(child, parent, key, visit)
		}
	}
}

// shellWords splits s into words the way a POSIX shell would before
// expansion: single quotes are literal, double quotes allow backslash
// escapes, a backslash outside quotes escapes the next character, and
// whitespace and the operators ; & | < > ( ) end a word. An unterminated
// quote ends at the end of s.
func shellWords(s string) []string {
	var words []string
	var word strings.Builder
	inWord := false
	flush := func() {
		if inWord {
			words = append(words, word.String())
			word.Reset()
			inWord = false
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && i+1 < len(s):
			i++
			word.WriteByte(s[i])
			inWord = true
		case c == '\'':
			inWord = true
			for i++; i < len(s) && s[i] != '\''; i++ {
				word.WriteByte(s[i])
			}
		case c == '"':
			inWord = true
			for i++; i < len(s) && s[i] != '"'; i++ {
				if s[i] == '\\' && i+1 < len(s) && strings.IndexByte("\"\\$`", s[i+1]) >= 0 {
					i++
				}
				word.WriteByte(s[i])
			}
		case strings.IndexByte(" \t\n\r;&|<>()", c) >= 0:
			flush()
		default:
			word.WriteByte(c)
			inWord = true
		}
	}
	flush()
	return words
}

// walkConfigStrings calls visit with every string value (and map key) in a
// decoded configuration document.
func walkConfigStrings(node any, visit func(string)) {
	switch value := node.(type) {
	case string:
		visit(value)
	case map[string]any:
		for key, child := range value {
			visit(key)
			walkConfigStrings(child, visit)
		}
	case map[any]any:
		for key, child := range value {
			walkConfigStrings(key, visit)
			walkConfigStrings(child, visit)
		}
	case []any:
		for _, child := range value {
			walkConfigStrings(child, visit)
		}
	case []map[string]any:
		for _, child := range value {
			walkConfigStrings(child, visit)
		}
	}
}

// firstAbsolutePath returns the first absolute path in a directive value,
// skipping systemd's "-", "@", "+", "!" execution prefixes.
func firstAbsolutePath(value string) string {
	for _, field := range strings.Fields(value) {
		trimmed := strings.TrimLeft(field, "-@+!:")
		if strings.HasPrefix(trimmed, "/") {
			return filepath.Clean(trimmed)
		}
	}
	return ""
}

// readFileBounded reads at most limit bytes and fails when the file exceeds
// that bound, rather than truncating silently.
func readFileBounded(path string, limit int64) (string, error) {
	// A FIFO, device, or socket would block an ordinary Open indefinitely.
	// Service definitions are regular files, so anything else is refused
	// rather than read.
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file (%s)", path, info.Mode().Type())
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return "", err
	}
	if int64(len(data)) > limit {
		return "", fmt.Errorf("%s exceeds the %d byte bound", path, limit)
	}
	return string(data), nil
}

// noteUnreadable records something the service collectors could not read.
// Every such gap makes the report partial: a definition that was not read
// may reference a workspace path that would otherwise look unreferenced.
func noteUnreadable(report *core.CollectorReport, detail string) {
	report.Unknowns++
	report.Status = core.CollectorPartial
	report.Detail = appendDetail(report.Detail, detail)
}
