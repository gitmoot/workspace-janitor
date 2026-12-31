package collect

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"unicode"

	"github.com/BurntSushi/toml"
	"github.com/gitmoot/workspace-janitor/internal/config"
	"github.com/gitmoot/workspace-janitor/internal/core"
	"github.com/gitmoot/workspace-janitor/internal/noentry"
	"gopkg.in/yaml.v3"
)

// Bounds for the small definition files the reference collectors parse.
const (
	maxUnitFileBytes = 256 << 10
	maxCronFileBytes = 256 << 10
	maxPM2DumpBytes  = 4 << 20
)

// gatherServiceReferences collects paths referenced by systemd units, cron
// tables, PM2 process dumps, configuration files, Gitmoot and stagehand
// pipelines, and Docker containers.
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
	if len(sources.SystemdDirs) == 0 && len(sources.CronPaths) == 0 && len(sources.PM2Dumps) == 0 && len(sources.ConfigFiles) == 0 && sources.GitmootPipelines == "" && len(sources.StagehandDirs) == 0 && sources.StagehandStateDir == "" && sources.DockerSocket == "" {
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
		gatherDocker,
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
		if opts.closedSource(report, dir) {
			continue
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
		// The kernel resolves a relative link target from the directory the
		// link really lives in, so relative targets are matched on real paths.
		// An unresolvable directory only loses relative multi-component targets.
		real, err := filepath.EvalSymlinks(dir)
		if err != nil {
			real = ""
		}
		sources = append(sources, systemdDirectory{path: filepath.Clean(dir), real: real, root: root, names: names.names})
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
			refs = append(refs, readUnitReferences(source.path, name, unitFile(source.real, name), content, report)...)
		}
	}
	for _, link := range aliases {
		if ctx.Err() != nil {
			return refs
		}
		source := sources[link.directory]
		target, err := source.root.Readlink(link.name)
		if err == nil && filepath.IsAbs(target) && opts.closedSource(report, target) {
			continue
		}
		if _, kind := systemdAliasTarget(link, target, sources); err == nil && kind == aliasLinksOutside {
			content, err := readLinkedUnit(source.root, link.name, target, aliasInfos[link])
			if err != nil {
				noteUnreadable(report, fmt.Sprintf("unproven linked unit %s: %v",
					filepath.Join(source.path, link.name), err))
				continue
			}
			report.Visited++
			real, _ := filepath.EvalSymlinks(filepath.Dir(target))
			refs = append(refs, readUnitReferences(source.path, link.name, unitFile(real, filepath.Base(target)), content, report)...)
			continue
		}
		if err := proveSystemdAlias(link, sources, scanned, aliasInfos); err != nil {
			noteUnreadable(report, fmt.Sprintf("unproven unit alias %s: %v",
				filepath.Join(source.path, link.name), err))
			continue
		}
		report.Visited++ // known alias/mask, never a second copy of its target's refs
	}
	return refs
}

type systemdDirectory struct {
	path string
	// real is path with every symlink resolved, or "" when it could not be.
	real  string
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

// readLinkedUnit reads a unit installed with `systemctl link`: a symlink in a
// configured directory whose absolute target is a unit file in a directory
// that is not configured (dev2306 2026-12-21: two ordstudio-pixel units in
// its state folders made every release on the host unproven). systemd loads
// that file as the unit, so its references count like any configured
// unit's. The target must be a bounded regular file, and the alias must name
// it before and after the read.
func readLinkedUnit(aliasRoot *os.Root, alias, target string, listed os.FileInfo) (string, error) {
	root, err := os.OpenRoot(filepath.Dir(target))
	if err != nil {
		return "", fmt.Errorf("linked unit directory unavailable: %w", err)
	}
	defer root.Close()
	name := filepath.Base(target)
	info, err := root.Lstat(name)
	if err != nil {
		return "", fmt.Errorf("linked unit unavailable: %w", err)
	}
	content, err := readSystemdUnit(root, name, info)
	if err != nil {
		return "", fmt.Errorf("linked unit %s: %w", target, err)
	}
	now, err := aliasRoot.Lstat(alias)
	if err != nil || !sameUnitFile(listed, now) {
		return "", errors.New("alias changed during read")
	}
	if again, err := aliasRoot.Readlink(alias); err != nil || again != target {
		return "", errors.New("alias changed during read")
	}
	return content, nil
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
		next, kind := systemdAliasTarget(current, target, sources)
		if kind != aliasNamesConfigured {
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

type aliasKind int

const (
	aliasUnproven        aliasKind = iota // not a target the collector accepts
	aliasNamesConfigured                  // a unit in a configured directory
	aliasLinksOutside                     // `systemctl link`: a unit file elsewhere
)

// systemdAliasTarget classifies what an alias names. The target's directory
// is resolved as the kernel resolves it, from the directory the link really
// lives in and through any symlink on the way (dracut installs
// ../../dracut/modules.d/<module>/<unit>.service; a merged-/usr host spells
// /usr/lib as /lib), and compared to each configured directory's real path.
// Only directories are looked up; nothing in them is read. Only an absolute
// target may lead outside the configured directories.
func systemdAliasTarget(from unitLocation, target string, sources []systemdDirectory) (unitLocation, aliasKind) {
	if target == "" || target != filepath.Clean(target) || !strings.HasSuffix(target, ".service") {
		return unitLocation{}, aliasUnproven
	}
	name := filepath.Base(target)
	if name == target {
		return unitLocation{directory: from.directory, name: name}, aliasNamesConfigured
	}
	dir, outside := filepath.Dir(target), aliasLinksOutside
	if !filepath.IsAbs(target) {
		base := sources[from.directory].real
		if base == "" {
			return unitLocation{}, aliasUnproven
		}
		// base holds no symlink and target is clean, so its leading ".."
		// elements can be applied to the text.
		dir, outside = filepath.Join(base, dir), aliasUnproven
	}
	real, err := filepath.EvalSymlinks(dir)
	for i, source := range sources {
		if dir == source.path || err == nil && real == source.real {
			return unitLocation{directory: i, name: name}, aliasNamesConfigured
		}
	}
	return unitLocation{}, outside
}

// readUnitReferences is systemdUnitReferences for a unit loaded from dir,
// whose real path is file (elsewhere for a linked unit). A path that cannot
// be established is unknown state, never dropped.
func readUnitReferences(dir, unit, file, content string, report *core.CollectorReport) []Reference {
	specifiers := unitSpecifiers(dir)
	if file != "" {
		for _, values := range specifiers {
			values['y'] = file
			values['Y'] = filepath.Dir(file)
		}
	}
	refs, unresolved := systemdUnitReferences(unit, content, specifiers)
	if len(unresolved) > 0 {
		noteUnreadable(report, fmt.Sprintf("unit %s names %d path(s) through specifiers that cannot be resolved: %s",
			filepath.Join(dir, unit), len(unresolved), unresolved[0]))
	}
	return refs
}

// unitFile is the real path of a unit file in realDir, or "" when realDir
// could not be resolved: %y and %Y then stay unknown.
func unitFile(realDir, name string) string {
	if realDir == "" {
		return ""
	}
	return filepath.Join(realDir, name)
}

// unitSpecifiers returns the values of the directory specifiers for units
// loaded from dir (systemd.unit(5), "Specifiers"). There are two sets for a
// user manager: %S and %L moved from ~/.config to ~/.local/state in systemd
// 254, and recording both only adds protection. A value is given only where
// it is certain; the rest of pathSpecifiers stays unknown.
func unitSpecifiers(dir string) []map[byte]string {
	dir = filepath.Clean(dir)
	home, user := strings.CutSuffix(dir, "/.config/systemd/user")
	if !user && filepath.Base(dir) != "user" {
		return []map[byte]string{{
			'h': "/root", 'E': "/etc", 'C': "/var/cache", 'S': "/var/lib", 'L': "/var/log", 'D': "/usr/share",
			't': "/run", 'd': "/run/credentials", 'T': "/tmp", 'V': "/var/tmp",
		}}
	}
	// Runtime directories are never inventoried, so any user's will do.
	runtime := fmt.Sprintf("/run/user/%d", os.Getuid())
	current := map[byte]string{'t': runtime, 'd': runtime + "/credentials", 'T': "/tmp", 'V': "/var/tmp"}
	if !user || home == "" {
		return []map[byte]string{current} // shared by every user's manager: no one home
	}
	current['h'] = home
	current['E'] = home + "/.config"
	current['C'] = home + "/.cache"
	current['D'] = home + "/.local/share"
	current['S'] = home + "/.local/state"
	current['L'] = home + "/.local/state/log"
	before254 := maps.Clone(current)
	before254['S'] = home + "/.config"
	before254['L'] = home + "/.config/log"
	return []map[byte]string{current, before254}
}

// pathSpecifiers are the specifiers that expand to an absolute path. Any
// other one is a name (%i, %n, %u, %H, ...), so a word it starts is relative.
// %I is one of those: unescaping leaves out the leading slash, which %f adds,
// and units use it for addresses, ports and displays (-listen %I:443).
const pathSpecifiers = "hECSLDtdTVYyf"

// unresolvedSpecifier stands for the "%" of a path specifier without a known
// value, to tell it from a "%" that cannot start an absolute path.
const unresolvedSpecifier = "\x00"

func expandSpecifiers(value string, specifiers map[byte]string) string {
	if !strings.Contains(value, "%") {
		return value
	}
	var out strings.Builder
	for i := 0; i < len(value); i++ {
		if value[i] != '%' || i+1 == len(value) {
			out.WriteByte(value[i])
			continue
		}
		i++
		if value[i] == '%' {
			out.WriteByte('%')
		} else if known, ok := specifiers[value[i]]; ok {
			out.WriteString(known)
		} else if strings.IndexByte(pathSpecifiers, value[i]) >= 0 {
			out.WriteString(unresolvedSpecifier)
			out.WriteByte(value[i])
		} else {
			out.WriteByte('%')
			out.WriteByte(value[i])
		}
	}
	return out.String()
}

// systemdUnitReferences extracts path-valued directives from a unit file,
// under each set of specifier values, and the paths whose start no known
// specifier resolves.
func systemdUnitReferences(unit, content string, specifiers []map[byte]string) (refs []Reference, unresolved []string) {
	for _, line := range systemdLogicalLines(content) {
		key, value, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		var extract func(string) (paths, unresolved []string)
		var signal string
		switch key {
		case "WorkingDirectory":
			extract, signal = workingDirectoryPaths, "systemd_working_directory"
		case "ExecStart", "ExecStartPre", "ExecStartPost", "ExecStop", "ExecReload":
			extract, signal = execPaths, "systemd_exec"
		default:
			// Environment and EnvironmentFile intentionally fall here: their
			// values are never read.
			continue
		}
		var paths []string
		for _, values := range specifiers {
			found, unknown := extract(expandSpecifiers(value, values))
			paths = appendNew(paths, found...)
			unresolved = appendNew(unresolved, unknown...)
		}
		for _, path := range paths {
			refs = append(refs, Reference{
				Path:       path,
				Source:     core.SourceService,
				Protection: core.ProtectServiceReference,
				Signal:     signal,
				Detail:     fmt.Sprintf("systemd unit %s %s", unit, key),
			})
		}
	}
	return refs, unresolved
}

// appendNew appends the values list does not hold yet, in order.
func appendNew(list []string, values ...string) []string {
	for _, value := range values {
		if !slices.Contains(list, value) {
			list = append(list, value)
		}
	}
	return list
}

func gatherCron(ctx context.Context, opts *Options, report *core.CollectorReport) []Reference {
	var refs []Reference
	for _, target := range opts.ServiceSources.CronPaths {
		if ctx.Err() != nil {
			return refs
		}
		if opts.closedSource(report, target) {
			continue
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
			if opts.closedSource(report, file) {
				continue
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
		if opts.closedSource(report, dump) {
			continue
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
		if opts.closedSource(report, file) {
			continue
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
	if path == "" || opts.closedSource(report, path) {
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
		found, unresolved, err := specPathReferences(spec, "gitmoot_pipeline_path", "used by enabled Gitmoot pipeline "+name, nil, nil, opts.noEntry)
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
		if opts.closedSource(report, dir) {
			continue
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
			if opts.closedSource(report, file) {
				continue
			}
			content, err := readFileBounded(file, maxPM2DumpBytes)
			if err != nil {
				noteUnreadable(report, fmt.Sprintf("could not read %s: %v", file, err))
				continue
			}
			report.Visited++
			refs = append(refs, stagehandSpecRefs(content, "used by stagehand pipeline "+file, runtime, runsDir, dir, file, prefixes, opts.noEntry, report)...)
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
	if opts.closedSource(report, path) {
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
		refs = append(refs, stagehandSpecRefs(spec, detail, runtime, runsDir, source, "stagehand pipeline "+name, prefixes, opts.noEntry, report)...)
	}
	if err := rows.Err(); err != nil {
		noteUnreadable(report, fmt.Sprintf("could not read stagehand pipelines: %v", err))
	}
	return refs
}

// specField classifies a spec field for specPathReferences; the zero value
// is shell text.
type specField int

const (
	// specLiteral fields name one file the caller resolves itself.
	specLiteral specField = iota + 1
	// specProse fields are text for a person or an agent, never run by a
	// shell: they are not read at all, so they name no path, set no
	// variable and leave nothing unresolved.
	specProse
	// specEnv fields are the entries of an env map: each sets exactly the
	// variable its key declares, and its value is searched for paths but is
	// not shell text, so a NAME=value word in it sets nothing.
	specEnv
	// specEnvList fields are the items of an env list (env: [NAME=value]):
	// each item sets NAME to everything after its first "=", spaces
	// included, and is searched for paths without shell splitting. A
	// scalar under the same key (env: NAME=value) is not one.
	specEnvList
	// specCommand fields are shell commands (commandKeys): their words are
	// paths, and their NAME=value words set variables.
	specCommand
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

// specFieldOf classifies a string value of key in a map that sits under
// parent, by where the walker found it (origin). An entry of an env map is
// an environment variable whatever its name, so it is never a literal,
// prose or command field; fields overrides the command and env-list
// defaults.
func specFieldOf(fields map[string]specField, parent, key string, origin valueOrigin) specField {
	if isEnvMap(parent) {
		if origin == originEntry {
			return specEnv
		}
		return 0
	}
	if field := fields[strings.ToLower(key)]; field != 0 {
		return field
	}
	if commandKeys[strings.ToLower(key)] {
		return specCommand
	}
	if isEnvMap(key) && origin == originListItem {
		return specEnvList
	}
	return 0
}

// isEnvMap reports whether a map under key parent is an environment map,
// whose entries are variable names and values.
func isEnvMap(parent string) bool {
	return strings.EqualFold(parent, "env") || strings.EqualFold(parent, "environment")
}

// stagehandSpecRefs extracts the references of one stagehand spec and folds
// run-directory paths into <state>/runs (see gatherStagehand). A relative
// file field (prompt_file, env_file, ...) is resolved against source, the
// directory stagehand resolves it against; without an absolute source it is
// unresolved. label names the spec in unreadable notes.
func stagehandSpecRefs(spec, detail string, runtime map[string]string, runsDir, source, label string, prefixes *stagehandPrefixes, noEntry noentry.Guard, report *core.CollectorReport) []Reference {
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
	walkConfigKeyedStrings(docs, func(parent, key, value string, origin valueOrigin) {
		if specFieldOf(stagehandFields, parent, key, origin) != specLiteral || value == "" {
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
	found, unresolved, err := specPathReferences(spec, "stagehand_path", detail, runtime, stagehandFields, noEntry)
	if err != nil {
		noteUnreadable(report, fmt.Sprintf("could not parse %s: %v", label, err))
		return refs
	}
	if len(unresolved) > 0 {
		noteUnreadable(report, fmt.Sprintf("%s uses paths that cannot be resolved: %s", label, strings.Join(unresolved, " ")))
	}
	for _, ref := range found {
		if !strings.Contains(ref.Path, stagehandRunPlaceholder) {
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
	seen    map[string]string
	noEntry noentry.Guard
}

func newStagehandPrefixes(ctx context.Context, opts *Options) *stagehandPrefixes {
	return &stagehandPrefixes{ctx: ctx, roots: opts.ServiceSources.InventoryRoots, limits: opts.Limits, observed: observedRoots(opts), seen: map[string]string{}, noEntry: opts.noEntry}
}

// observedRoots lists every root entries may be observed through: the
// policy inventory roots, the other observed roots and the roots this
// collection scans. Each collector resolves them under its own failure
// policy (stagehandPrefixes.aliased, dockerRootAliases).
func observedRoots(opts *Options) []string {
	roots := append(append([]string(nil), opts.ServiceSources.InventoryRoots...), opts.ServiceSources.ObservedRoots...)
	for _, root := range opts.Roots {
		roots = append(roots, root.Path)
	}
	return roots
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
	if s.noEntry.Overlaps(prefix) {
		return "checking " + prefix + " for symlinks would enter a protect.never_enter directory"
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
//     in command fields, env map entries (env: {NAME: value}), env list
//     items (env: [NAME=value], the whole rest after "="), and
//     ${NAME:-default} fallbacks. No other value sets a variable. HOME is
//     the janitor's own HOME: pipelines
//     on this host run as the same user. runtime adds variables the runner
//     itself sets.
//   - Each expanded word counts, as does the value after every = and each
//     :-separated part of it. A URL (scheme://...) in that chain ends it:
//     a remote URL names no host path (its query is not read), and a local
//     file URL names its path; a value assigned to a *PATH name is a path
//     list even when it looks like a URL (PATH=bin://work/bin).
//   - A word still holding an unresolved expansion ($x, $(...), `...`) and a
//     / is a path whose location is unknown: the value may hold anything,
//     "..", included. It is returned as unresolved, and the caller must
//     treat the whole source as unknown.
//
// fields names fields that are not shell text: specLiteral fields the
// caller resolves itself, literally, and specProse fields, which are not
// read at all.
func specPathReferences(spec, signal, detail string, runtime map[string]string, fields map[string]specField, noEntry noentry.Guard) ([]Reference, []string, error) {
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
	// One classification gate for every binding rule (see specField).
	walkConfigKeyedStrings(docs, func(parent, key, value string, origin valueOrigin) {
		switch specFieldOf(fields, parent, key, origin) {
		case specEnv:
			setVar(key, value)
		case specEnvList:
			if name, val, ok := strings.Cut(value, "="); ok {
				setVar(name, val)
			}
		case specCommand:
			forEachWord(value, 0, func(word string) {
				if name, val, ok := strings.Cut(word, "="); ok {
					setVar(name, val)
				}
			})
		}
	})
	var refs []Reference
	var unresolved []string
	var currentKey string
	// currentDotted marks every path of the word being considered whose
	// spelling, before any expansion or in a substituted value, has a "."
	// or ".." component.
	var currentDotted bool
	emit := func(path string) {
		p := filepath.Clean(path)
		if !filepath.IsAbs(p) {
			return
		}
		// The lexical root protects nothing, but the spelling may still
		// land elsewhere through a symlink (/a/link/../..): resolve it.
		if p != "/" {
			refs = append(refs, Reference{Path: p, Source: core.SourceService, Protection: core.ProtectServiceReference, Signal: signal, Detail: detail, specKey: currentKey,
				unclean: currentDotted || path != p})
		}
		// The program opens the spelled path, so the kernel follows its
		// symlinks: protect where it really lands too. Where that cannot
		// be established, the spec may reach anything: unresolved.
		// A path that enters a protect.never_enter directory is protected as
		// spelled; a symlink inside that directory is not looked for.
		if noEntry.Leads(path) {
			return
		}
		real, ok := realSpelledPath(path)
		if !ok {
			unresolved = append(unresolved, path)
		} else if real != p && real != "/" && real != "" {
			refs = append(refs, Reference{Path: real, Source: core.SourceService, Protection: core.ProtectServiceReference, Signal: signal, Detail: detail + " (through " + p + ")", specKey: currentKey})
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
			emit(path)
		}
	}
	// considerExpanded reads one expanded word: seg is the word, then the
	// value after each "=" in turn; name is the text before that "=".
	// dotted says whether the word's spelling had a "." or ".." component.
	considerExpanded := func(expanded string, dotted bool) {
		currentDotted = dotted
		seg, name, inValue := expanded, "", false
		for {
			kind, local := classifyURL(seg)
			// A *PATH value is a path list even when it looks like a URL
			// (PATH=bin://work/bin), but a file URL in it (MODEL_PATH=
			// file:///x) is read as one too: both readings count.
			switch kind {
			case localFileURL:
				// Percent-decoded bytes, never a shell pattern.
				emit(local)
			case ambiguousFileURL:
				// Unknown under any name, a *PATH one included
				// (MODEL_PATH=file:///{a,b}/x).
				unresolved = append(unresolved, seg)
			case unknownURL:
				if !isPathListName(name) {
					unresolved = append(unresolved, seg)
				}
			}
			if kind != notURL && !isPathListName(name) {
				break
			}
			add(seg)
			if inValue {
				for _, part := range strings.Split(seg, ":") {
					add(part)
				}
			}
			var ok bool
			if name, seg, ok = strings.Cut(seg, "="); !ok {
				break
			}
			inValue = true
		}
	}
	// considerSpan reads one line of text beside a backtick in an inline
	// program. Usage text (/opt/my tool [--file=/x] /y) is split into the
	// program and the rest of the line, and each option and operand is read
	// by the same rules as any other word, so a pattern that is no usage
	// option stays unresolved.
	considerSpan := func(line string, dotted bool) {
		if tilde, _, _ := strings.Cut(line, "/"); strings.HasPrefix(line, "~") && strings.ContainsAny(tilde, " \t") {
			// No user name holds a space: "~ approx" is several words.
			for _, field := range strings.Fields(line) {
				considerExpanded(field, dotted)
			}
			return
		}
		usage := usageLine.FindStringSubmatch(line)
		if usage == nil {
			considerExpanded(line, dotted)
			return
		}
		program, rest := usage[1], usage[2]
		considerExpanded(program, dotted)
		// readFrom returns the paths that text, which begins at a path start,
		// names as one path.
		readFrom := func(text string) []string {
			if hasFileScheme(text) {
				kind, local := classifyURL(text)
				if kind == localFileURL {
					return []string{local}
				}
				unresolved = append(unresolved, text)
				return nil
			}
			paths, ok := expandPathname(text)
			if !ok {
				unresolved = append(unresolved, text)
				return nil
			}
			return paths
		}
		// readSpan reads each word of text by itself. The text does not say
		// where a name with spaces or brackets ends, so it also reads each
		// path start up to every later word end, on into tail: the brackets
		// there are part of the name, not a pattern.
		readSpan := func(text, tail string) {
			words := wordSpans(text)
			if len(words) == 0 {
				return
			}
			tail = text[words[len(words)-1][1]:] + tail
			tailWords := wordSpans(tail)
			for i, word := range words {
				field := text[word[0]:word[1]]
				considerExpanded(field, dotted)
				for _, at := range pathStarts(field) {
					start := word[0] + at
					if colon := strings.IndexByte(text[start:], ':'); colon > 0 {
						// The name may also end in a path list.
						for _, path := range readFrom(text[start : start+colon]) {
							emit(path)
						}
					}
					var paths []string
					for _, last := range words[i:] {
						paths = slices.DeleteFunc(readFrom(text[start:last[1]]), nameTooLong)
						if len(paths) == 0 {
							break
						}
						for _, path := range paths {
							emit(path)
						}
					}
					for _, path := range paths {
						for _, last := range tailWords {
							name := path + tail[:last[1]]
							if nameTooLong(name) {
								break
							}
							emit(name)
						}
					}
				}
			}
		}
		readSpan(program, rest)
		for _, part := range usagePart.FindAllStringSubmatchIndex(rest, -1) {
			if part[2] >= 0 {
				readSpan(rest[part[2]:part[3]], "")
			} else {
				readSpan(rest[part[0]:part[1]], rest[part[1]:])
			}
		}
	}
	// inProgram is set while the words of an inline program are read, in
	// which no shell expands a backtick.
	var inProgram bool
	consider := func(word string) {
		expansions, dotted := expandWord(word, vars)
		dotted = dotted || hasDotComponent(word)
		for _, expanded := range expansions {
			// An expansion still present may hold any value, including "..",
			// so no part of the word bounds where it points: unresolved.
			if unresolvedExpansion.MatchString(expanded) {
				if inProgram {
					// Text to Python: a path beside a backtick is still named,
					// also one with a space or parenthesis that splitting into
					// words cuts up (#386). No path goes on past its line.
					for part := range strings.SplitSeq(expanded, "`") {
						line, _, _ := strings.Cut(part, "\n")
						considerSpan(line, dotted)
					}
					continue
				}
				if strings.Contains(expanded, "/") {
					unresolved = append(unresolved, word)
				}
				continue
			}
			considerExpanded(expanded, dotted)
		}
	}
	// considerURLValue reads an env value spelled as a URL both ways it
	// reaches a program. Quoted ("$V") it is one value, so & ( ) ' inside
	// a file URL do not split it. Expanded unquoted it splits on the
	// default IFS bytes only (space, tab, newline; & ; ( ) and U+00A0 stay
	// data), and each field is one argument (file:///src --output /p).
	// Both readings always count: nothing in the spec says which one the
	// program sees, so an ambiguous intact file URL is unresolved even when
	// its fields read cleanly (file:///a file:///b fails closed; #284).
	considerURLValue := func(value string) {
		consider(value)
		fields := strings.FieldsFunc(value, func(r rune) bool { return r == ' ' || r == '\t' || r == '\n' })
		if len(fields) == 1 && fields[0] == value {
			return
		}
		for _, field := range fields {
			considerExpanded(field, hasDotComponent(field))
		}
	}
	// A path field's whole value is one path and may contain spaces
	// (cwd: /a b). A command field is shell text: only its words count, or a
	// whole command line would be read as one long path.
	walkConfigKeyedStrings(docs, func(parent, key, value string, origin valueOrigin) {
		currentKey = key
		switch specFieldOf(fields, parent, key, origin) {
		case specLiteral, specProse:
			return
		case specEnv:
			// The process receives the value intact. A *PATH value is a
			// path list (NAME=value); a URL-spelled value is read whole
			// and by its fields. Any other value is scanned word by word
			// below (it may hold options).
			if isPathListName(key) {
				consider(key + "=" + value)
				return
			}
			if looksLikeURL(value) {
				considerURLValue(value)
				return
			}
		case specEnvList:
			// One word, spaces included: consider still takes the value
			// after each = and every :-separated part (PATH=/a:/b). A
			// URL-spelled value is read as an env map's is.
			if name, v, ok := strings.Cut(value, "="); ok && !isPathListName(name) && looksLikeURL(v) {
				considerURLValue(v)
				return
			}
			consider(value)
			return
		case specCommand:
			program, inline := inlineProgram(value)
			for _, word := range shellWords(value) {
				inProgram = inline && word == program
				inline = inline && !inProgram
				consider(word)
				if holdsWords(word) {
					forEachWord(word, 1, consider)
				}
			}
			inProgram = false
			return
		}
		if whole := strings.TrimSpace(value); strings.HasPrefix(whole, "/") && !strings.Contains(whole, "\n") {
			consider(whole)
		}
		forEachWord(value, 0, consider)
	})
	return refs, unresolved, nil
}

var (
	shellName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	// urlScheme matches the start of a URL (RFC 3986 scheme then //).
	urlScheme = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)
	// shellParam matches ${NAME}, ${NAME:-default}, ${NAME-default},
	// ${NAME:=default} and $NAME.
	shellParam = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?[-=]([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)`)
	// unresolvedExpansion is anything a shell would still expand.
	unresolvedExpansion = regexp.MustCompile("\\$|`")
	// usageLine splits usage text into the program and the rest of the line
	// starting at its first bracketed option. Operands after or between
	// options may be plain words, paths starting with / or ~, or options
	// with = (such as --out=/x/y), all without glob or brace characters;
	// a relative word holding / (/data/Run [-a] x/in.json) stays unresolved.
	usageLine = regexp.MustCompile(`^(.*?)(\s+\[-[-A-Za-z0-9][^\[\]*?{}]*\](?:\s+(?:\[-[-A-Za-z0-9][^\[\]*?{}]*\]|[/~][^\s\[\]*?{}]*|-[^/\s~\[\]*?{}]*=[^\s\[\]*?{}]*|[^/\s~\[\]*?{}]+))*\s*)$`)
	// usagePart matches one bracketed option (capturing its body) or the
	// operands between two options in the rest of a usage line.
	usagePart = regexp.MustCompile(`\[([^\]]*)\]|[^\[\]]+`)
)

// wordSpans returns the start and end of each word of s, split at the same
// white space as strings.Fields.
func wordSpans(s string) [][2]int {
	var spans [][2]int
	start := -1
	for i, r := range s {
		if !unicode.IsSpace(r) {
			if start < 0 {
				start = i
			}
		} else if start >= 0 {
			spans = append(spans, [2]int{start, i})
			start = -1
		}
	}
	if start >= 0 {
		spans = append(spans, [2]int{start, len(s)})
	}
	return spans
}

// pythonProgram matches a Python call up to the opening quote of the program
// it takes as its -c argument. Python must be the command itself: after
// another command (flock, su, docker run, eval, ssh) the word may be a lock
// file, a user or an image, and a shell may read the program (#375). A
// spelling it does not know leaves the word unresolved, which blocks removals.
// No option may hold an m: after -mNAME the -c belongs to that module.
var pythonProgram = regexp.MustCompile(`^\s*(?:exec[ \t]+)?(?:/[A-Za-z0-9._/-]*/)?python[0-9.]*(?:[ \t]+-[A-Za-ln-z]+)*[ \t]+-[A-Za-ln-z]*c[ \t]+'`)

// shellSeparators are the bytes that end an unquoted shell word.
const shellSeparators = " \t\r\n;&|<>()"

// inlineProgram returns the Python program that command passes in single
// quotes, as the word the program receives. The shell expands nothing in it,
// so a backtick there is never a command substitution, whatever the text
// around it looks like. What the program itself computes or hands to another
// shell is as unknown as in a script file, which is not read either; the
// absolute paths it names are still protected. A program with a $ is left
// out, since the pipeline runner might fill that in, and so is one quoted any
// other way. For a single quote inside the program the quoting is closed,
// followed by a double-quoted or escaped one, and reopened.
func inlineProgram(command string) (string, bool) {
	at := pythonProgram.FindStringIndex(command)
	if at == nil {
		return "", false
	}
	var program strings.Builder
	rest := command[at[1]-1:]
	for rest != "" && strings.IndexByte(shellSeparators, rest[0]) < 0 {
		switch {
		case strings.HasPrefix(rest, `"'"`):
			program.WriteByte('\'')
			rest = rest[3:]
		case strings.HasPrefix(rest, `\'`):
			program.WriteByte('\'')
			rest = rest[2:]
		case rest[0] == '\'':
			part, after, closed := strings.Cut(rest[1:], "'")
			if !closed {
				return "", false
			}
			program.WriteString(part)
			rest = after
		default:
			return "", false
		}
	}
	text := program.String()
	return text, !strings.Contains(text, "$")
}

// isPathListName reports whether name is a variable holding a :-separated
// directory list (PATH, LD_LIBRARY_PATH, PYTHONPATH, ...).
func isPathListName(name string) bool {
	return shellName.MatchString(name) && strings.HasSuffix(name, "PATH")
}

// urlKind classifies a scheme://... (or file:) value.
type urlKind int

const (
	notURL urlKind = iota
	// networkURL names a resource on a network service, never a host path.
	networkURL
	// localFileURL is a file URL on this host; it names its path.
	localFileURL
	// ambiguousFileURL is a file URL that readers resolve differently: what
	// it reaches is unknown under any name.
	ambiguousFileURL
	// unknownURL is any other URL: what it reaches is unknown.
	unknownURL
)

// networkSchemes are URL schemes whose target is a network service.
var networkSchemes = map[string]bool{
	"http": true, "https": true, "ws": true, "wss": true, "ftp": true, "ftps": true, "sftp": true, "ssh": true,
	"git": true, "git+ssh": true, "git+https": true, "s3": true, "gs": true, "postgres": true, "postgresql": true,
	"mysql": true, "redis": true, "rediss": true, "mongodb": true, "mongodb+srv": true, "amqp": true, "amqps": true,
	"smtp": true, "smtps": true, "imap": true, "imaps": true, "ldap": true, "ldaps": true, "tcp": true, "udp": true,
	"grpc": true, "nats": true, "kafka": true, "docker": true, "oci": true, "rtmp": true, "rtsp": true,
}

// classifyURL reports what kind of URL s is and, for a file URL on this
// host (file:/p, file:///p, file://localhost/p, file://127.0.0.1/p), the
// path it names. A network URL names no host path (its query and
// fragment are not paths either). Anything about a file URL that readers
// treat differently makes it unknown, never silently empty: another
// host (curl rejects even [::1]), a relative path, a malformed escape,
// ".", ".." (encoded or not), empty or encoded "/" segments (dot-segment
// removal order), a raw ? or # (query for curl, part of the name for
// other readers), raw glob characters { } [ ] * (curl expands them), and
// a raw backslash or control byte (WHATWG parsers turn \ into / and drop
// tabs; curl keeps them). Their percent-encoded forms are literal. So is
// a value that becomes a file URL only after WHATWG strips leading or
// trailing controls and spaces or removes tabs and newlines (fi\tle:).
// All of these are ambiguousFileURL.
func classifyURL(s string) (urlKind, string) {
	cleaned := whatwgClean(s)
	if cleaned != s && hasFileScheme(cleaned) {
		return ambiguousFileURL, ""
	}
	if !hasFileScheme(s) {
		// A network URL is one however a parser cleans it (\thttps://).
		if !urlScheme.MatchString(cleaned) {
			return notURL, ""
		}
		scheme, _, _ := strings.Cut(cleaned, "://")
		if networkSchemes[strings.ToLower(scheme)] {
			return networkURL, ""
		}
		return unknownURL, ""
	}
	path := s[5:]
	if authority, ok := strings.CutPrefix(path, "//"); ok {
		host, rest, _ := strings.Cut(authority, "/")
		switch strings.ToLower(host) {
		case "", "localhost", "127.0.0.1":
		default:
			return ambiguousFileURL, ""
		}
		path = "/" + rest
	}
	if !strings.HasPrefix(path, "/") {
		return ambiguousFileURL, ""
	}
	if strings.ContainsAny(path, "?#{}[]*\\") || strings.ContainsFunc(path, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return ambiguousFileURL, ""
	}
	if path == "/" {
		return localFileURL, "/"
	}
	segments := strings.Split(strings.TrimSuffix(path[1:], "/"), "/")
	for _, segment := range segments {
		decoded, err := url.PathUnescape(segment)
		if err != nil || segment == "" || decoded == "." || decoded == ".." || strings.Contains(decoded, "/") {
			return ambiguousFileURL, ""
		}
	}
	decoded, err := url.PathUnescape(path)
	if err != nil {
		return ambiguousFileURL, ""
	}
	return localFileURL, decoded
}

// pathStarts returns where in word a path may begin: at its start, after an
// "=" and after a ":". A path list may have begun in an earlier word, so a
// ":" counts without an "=" before it.
func pathStarts(word string) []int {
	var starts []int
	add := func(at int) {
		rest := word[at:]
		// "~ approx" is two words: no user name holds a space.
		if (strings.HasPrefix(rest, "/") || hasFileScheme(rest) || strings.HasPrefix(rest, "~") && strings.Contains(rest, "/")) &&
			!slices.Contains(starts, at) {
			starts = append(starts, at)
		}
	}
	at, name := 0, ""
	for {
		add(at)
		seg := word[at:]
		if kind, _ := classifyURL(seg); kind != notURL && !isPathListName(name) {
			return starts
		}
		for i := range len(seg) {
			if seg[i] == ':' {
				add(at + i + 1)
			}
		}
		var ok bool
		if name, _, ok = strings.Cut(seg, "="); !ok {
			return starts
		}
		at += len(name) + 1
	}
}

// nameTooLong reports whether the last name in path is longer than a file
// name can be. Text added to such a path never makes it one that exists.
func nameTooLong(path string) bool {
	return len(path)-strings.LastIndexByte(path, '/')-1 > 255
}

// hasFileScheme reports whether s starts with the file: scheme.
func hasFileScheme(s string) bool {
	return len(s) >= 5 && strings.EqualFold(s[:5], "file:")
}

// looksLikeURL reports whether s is spelled as a URL, as a WHATWG parser
// would see it (classifyURL decides what it reaches).
func looksLikeURL(s string) bool {
	cleaned := whatwgClean(s)
	return hasFileScheme(cleaned) || urlScheme.MatchString(cleaned)
}

// whatwgClean is s as a WHATWG URL parser first sees it: leading and
// trailing C0 controls and spaces stripped, tabs and newlines removed.
func whatwgClean(s string) string {
	s = strings.TrimFunc(s, func(r rune) bool { return r <= ' ' })
	return strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, s)
}

// realSpelledPath is where the kernel lands when it opens path as spelled:
// a symlink is followed before a ".." after it is applied. real is "" when
// the open cannot succeed (a missing directory or a non-directory on the
// way). A path that does not exist resolves through its existing part
// (config.ResolvePath), after the part up to its last ".." is resolved
// the kernel's way. ok is false when the landing place cannot be
// established: an unreadable component, a symlink loop, too many links.
func realSpelledPath(path string) (real string, ok bool) {
	real, err := filepath.EvalSymlinks(path)
	switch {
	case err == nil:
		return real, true
	case errors.Is(err, syscall.ENOTDIR):
		return "", true
	case !errors.Is(err, fs.ErrNotExist):
		return "", false
	}
	parts := strings.Split(path, "/")
	for i := len(parts) - 1; i >= 0; i-- {
		if parts[i] != ".." {
			continue
		}
		base, err := filepath.EvalSymlinks(strings.Join(parts[:i+1], "/"))
		switch {
		case err == nil:
			return config.ResolvePath(filepath.Join(base, strings.Join(parts[i+1:], "/")))
		case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
			return "", true
		default:
			return "", false
		}
	}
	return config.ResolvePath(path)
}

// forEachWord calls visit with every shell word of text, splitting quoted
// words that are themselves commands again, a few levels deep.
func forEachWord(text string, depth int, visit func(string)) {
	for _, word := range shellWords(text) {
		visit(word)
		if depth < 3 && holdsWords(word) {
			forEachWord(word, depth+1, visit)
		}
	}
}

// holdsWords reports whether a quoted word may itself be a command.
func holdsWords(word string) bool { return strings.ContainsAny(word, shellSeparators) }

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

// valueOrigin says where a string sits in a configuration document.
type valueOrigin int

const (
	// originScalar is a whole document that is one string.
	originScalar valueOrigin = iota
	// originMapKey is the name of a map entry.
	originMapKey
	// originEntry is the string value of a map entry.
	originEntry
	// originListItem is a string item of a list (at any list depth).
	originListItem
)

// walkConfigKeyedStrings calls visit with every string value (and map key)
// in decoded configuration documents, the map key it sits under, the key
// its map sits under (parent), and where it sits (origin); list items
// inherit their list's keys.
func walkConfigKeyedStrings(docs []any, visit func(parent, key, value string, origin valueOrigin)) {
	for _, doc := range docs {
		walkKeyedStrings(doc, "", "", originScalar, visit)
	}
}

func walkKeyedStrings(node any, parent, key string, origin valueOrigin, visit func(parent, key, value string, origin valueOrigin)) {
	switch value := node.(type) {
	case string:
		visit(parent, key, value, origin)
	case map[string]any:
		for name, child := range value {
			visit(key, "", name, originMapKey)
			walkKeyedStrings(child, key, name, originEntry, visit)
		}
	case map[any]any:
		for name, child := range value {
			walkKeyedStrings(name, key, "", originMapKey, visit)
			text, _ := name.(string)
			walkKeyedStrings(child, key, text, originEntry, visit)
		}
	case []any:
		for _, child := range value {
			walkKeyedStrings(child, parent, key, originListItem, visit)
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
		case strings.IndexByte(shellSeparators, c) >= 0:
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

// systemdLogicalLines returns the directive lines of a unit file as systemd
// reads them: trimmed, without comments or blank lines, and with
// backslash-newline continuations joined by a space. Comment lines inside a
// continuation are skipped, as systemd skips them. Splitting on newlines
// alone left 'ExecStart=/usr/bin/python3 \' as the whole command (#352
// review), so the arguments on the following lines protected nothing.
func systemdLogicalLines(content string) []string {
	var lines []string
	var pending strings.Builder
	continuing := false
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if continuing && (strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";")) {
			continue
		}
		if !continuing && (line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";")) {
			continue
		}
		body, more := cutContinuation(line)
		if continuing {
			pending.WriteByte(' ')
		}
		pending.WriteString(body)
		continuing = more
		if !more {
			lines = append(lines, pending.String())
			pending.Reset()
		}
	}
	if continuing {
		lines = append(lines, pending.String())
	}
	return lines
}

// cutContinuation reports whether line ends in a backslash that is not
// itself escaped, and returns line without it.
func cutContinuation(line string) (string, bool) {
	n := 0
	for i := len(line) - 1; i >= 0 && line[i] == '\\'; i-- {
		n++
	}
	if n%2 == 1 {
		return strings.TrimSpace(line[:len(line)-1]), true
	}
	return line, false
}

// systemdExecPrefixes are the special-executable prefixes systemd accepts
// before an Exec* program (systemd.service(5), "Table 1").
const systemdExecPrefixes = "-@+!:|"

// execPaths returns every absolute path an Exec* command line names: the
// program (after systemd's special prefixes) and every argument, including
// --flag=/path, NAME=/path (env assignments) and -f/path values, each entry
// of a colon-separated list (PYTHONPATH=/a:/b, -v /host:/container), and
// words of quoted shell commands such as bash -c 'cd /x && ./run'. Recording
// only the program (#348) left 'python3 /root/app/run.py' protecting the
// interpreter, not the script. Extra references only add protection.
//
// value has its specifiers expanded. unresolved holds the paths that start
// with a specifier of unknown value; one later in a path stays as written,
// where the directories before it are still protected.
func execPaths(value string) (paths, unresolved []string) {
	addPath := func(word string) {
		path, unknown := absoluteOrUnresolved(word)
		if path != "" {
			paths = appendNew(paths, path)
		}
		if unknown != "" {
			unresolved = appendNew(unresolved, unknown)
		}
	}
	add := func(word string) {
		if !strings.Contains(word, ":") {
			addPath(word)
			return
		}
		if strings.HasPrefix(word, "/") {
			addPath(word) // one path that holds a colon, or a list
		}
		for _, part := range strings.Split(word, ":") {
			switch {
			case strings.HasPrefix(part, "//"): // the rest of a URL
			case len(part) == len(unresolvedSpecifier)+1 && strings.HasPrefix(part, unresolvedSpecifier):
				// -v %f:/data: the specifier is the whole path.
				unresolved = appendNew(unresolved, "%"+part[len(unresolvedSpecifier):])
			default:
				addPath(part)
			}
		}
	}
	first := true
	forEachWord(value, 0, func(word string) {
		if first {
			word = strings.TrimLeft(word, systemdExecPrefixes)
			first = false
		}
		if strings.HasPrefix(word, "/") || strings.HasPrefix(word, unresolvedSpecifier) {
			add(word)
			return
		}
		if !strings.HasPrefix(word, "-") && strings.Contains(word, ":") {
			add(word) // lib.jar:/srv/x.jar, volume:/data, %I:/srv/ws/k=v
		}
		if _, after, found := strings.Cut(word, "="); found {
			add(after)
		} else if strings.HasPrefix(word, "-") {
			if i := strings.IndexAny(word, "/"+unresolvedSpecifier); i > 0 {
				add(word[i:])
			}
		}
	})
	return paths, unresolved
}

// absoluteOrUnresolved returns word as a clean absolute path, or as an
// unresolved path when a path specifier of unknown value starts it, or
// neither.
func absoluteOrUnresolved(word string) (path, unresolved string) {
	display := strings.ReplaceAll(word, unresolvedSpecifier, "%")
	switch {
	case strings.HasPrefix(word, "/"):
		return filepath.Clean(display), ""
	case strings.HasPrefix(word, unresolvedSpecifier) && strings.Contains(word, "/"):
		return "", display
	}
	return "", ""
}

// workingDirectoryPaths returns the absolute path of a WorkingDirectory
// value, without its optional "-" (missing directory is not fatal) prefix.
// The value is always a path, so an unknown specifier alone is unresolved.
func workingDirectoryPaths(value string) (paths, unresolved []string) {
	value = strings.TrimPrefix(strings.TrimSpace(value), "-")
	if strings.HasPrefix(value, unresolvedSpecifier) {
		return nil, []string{strings.ReplaceAll(value, unresolvedSpecifier, "%")}
	}
	if path, _ := absoluteOrUnresolved(value); path != "" {
		return []string{path}, nil
	}
	return nil, nil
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

// closedSource reports whether reading path would enter a
// protect.never_enter directory, and records the source as unread.
func (o *Options) closedSource(report *core.CollectorReport, path string) bool {
	if !o.noEntry.Leads(path) {
		return false
	}
	noteUnreadable(report, fmt.Sprintf("did not read %s: %s", path, noentry.Reason))
	return true
}

// noteUnreadable records something the service collectors could not read.
// Every such gap makes the report partial: a definition that was not read
// may reference a workspace path that would otherwise look unreferenced.
func noteUnreadable(report *core.CollectorReport, detail string) {
	report.Unknowns++
	report.Status = core.CollectorPartial
	report.Detail = appendDetail(report.Detail, detail)
}
