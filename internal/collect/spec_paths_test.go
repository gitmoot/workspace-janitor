package collect

import (
	"context"
	"fmt"
	"github.com/gitmoot/workspace-janitor/internal/core"
	"github.com/gitmoot/workspace-janitor/internal/noentry"
	"math/rand/v2"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Review of #166: every valid pipeline path form must protect its folder.
// A miss reads as "not in use" and lets the folder be removed.
func TestSpecPathReferencesFindsEveryPathForm(t *testing.T) {
	spec := `
env:
  PIPE_HOME: /work/env-home
stages:
  - cwd: /work/pipeline bundle
    cmd: bash "/work/quoted dir/run.sh" --top 20
  - cmd: env --chdir=/work/chdir bash ./run.sh
  - cmd: R=/work/assigned PATH=/work/bin1:/work/bin2 sh -c 'cd /work/single && ./x' >/work/out.log
  - cmd: python3 /work/plain/run.py;echo done|tee /work/tee.txt
  - cmd: base=/work/base; bash "$base/pipelines/run.sh"
  - cmd: bash "${PIPELINE_DIR:-/work/fallback/pipelines}/run.sh"
  - cmd: EMPTY_DIR=; bash "${EMPTY_DIR:-/work/empty-fallback}/run.sh"
  - cmd: cat "$PIPE_HOME/conf"
    description: "Prose that isn't a path: don't match it"
`
	refs, unresolved, err := specPathReferences(spec, "s", "d", nil, nil, noentry.Guard{})
	if err != nil {
		t.Fatal(err)
	}
	if len(unresolved) != 0 {
		t.Fatalf("resolvable spec reported unresolved words: %q", unresolved)
	}
	exact := map[string]bool{}
	for _, ref := range refs {
		exact[ref.Path] = true
	}
	for _, want := range []string{
		"/work/pipeline bundle", "/work/quoted dir/run.sh", "/work/chdir", "/work/assigned",
		"/work/bin1", "/work/bin2", "/work/out.log", "/work/plain/run.py", "/work/tee.txt",
		"/work/single", "/work/base/pipelines/run.sh", "/work/fallback/pipelines/run.sh", "/work/env-home/conf",
		"/work/empty-fallback/run.sh",
	} {
		if !exact[want] {
			t.Errorf("missing %q", want)
		}
	}
}

// Only shell text and declared env names set variables: a literal file
// field, any other map key such as cwd, and a NAME=value word inside an
// env value set none, so a command using such a name stays unresolved
// rather than resolving to a fabricated path.
func TestSpecPathReferencesOnlyShellTextAndEnvKeysSetVariables(t *testing.T) {
	for _, spec := range []string{
		"env_file: /etc/x.env\nstages:\n  - cmd: bash \"$env_file/run.sh\"\n",
		"prompt_file: OUT=/work/decoy\nstages:\n  - cmd: bash \"$OUT/run.sh\"\n",
		"env:\n  BUILD_FLAGS: '--define OUT=/work/decoy'\nstages:\n  - cmd: bash \"$OUT/run.sh\"\n",
		"stages:\n  - cwd: /work/decoy\n    cmd: bash \"$cwd/run.sh\"\n",
		"stages:\n  - cwd: /work/checkout WORKSPACE=staging\n    cmd: bash \"$WORKSPACE/run.sh\"\n",
		"env: WORKSPACE=staging\nstages:\n  - cmd: bash \"$WORKSPACE/run.sh\"\n",
		"env:\n  - BUILD_FLAGS=--define WORKSPACE=staging\nstages:\n  - cmd: bash \"$WORKSPACE/run.sh\"\n",
	} {
		refs, unresolved, err := specPathReferences(spec, "s", "d", nil, stagehandFields, noentry.Guard{})
		if err != nil {
			t.Fatal(err)
		}
		if len(unresolved) != 1 {
			t.Errorf("%q: unresolved = %q, want the command's one word; refs %+v", spec, unresolved, refs)
		}
	}
}

// An env list item sets its name to everything after the first "=", spaces
// included: the shell never splits it.
func TestSpecPathReferencesEnvListItemKeepsWholeValue(t *testing.T) {
	spec := "env:\n  - WORKSPACE=/work/actual script folder\nstages:\n  - cmd: bash \"$WORKSPACE/run.sh\"\n"
	refs, unresolved, err := specPathReferences(spec, "s", "d", nil, stagehandFields, noentry.Guard{})
	if err != nil || len(unresolved) != 0 {
		t.Fatalf("unresolved = %q, err = %v", unresolved, err)
	}
	var paths []string
	for _, ref := range refs {
		paths = append(paths, ref.Path)
	}
	for _, want := range []string{"/work/actual script folder", "/work/actual script folder/run.sh"} {
		if !slices.Contains(paths, want) {
			t.Errorf("references = %q, want %s", paths, want)
		}
	}
	if slices.Contains(paths, "/work/actual") {
		t.Errorf("references = %q, include the truncated /work/actual", paths)
	}
}

// An env list PATH protects each of its directories, as it did before list
// items stopped being shell-split.
func TestSpecPathReferencesEnvListPathProtectsEachDirectory(t *testing.T) {
	spec := "env:\n  - PATH=/usr/bin:/work/workspace-bin\nstages:\n  - cmd: nightly\n"
	refs, unresolved, err := specPathReferences(spec, "s", "d", nil, stagehandFields, noentry.Guard{})
	if err != nil || len(unresolved) != 0 {
		t.Fatalf("unresolved = %q, err = %v", unresolved, err)
	}
	for _, ref := range refs {
		if ref.Path == "/work/workspace-bin" {
			return
		}
	}
	t.Fatalf("references = %+v, want /work/workspace-bin", refs)
}

// A remote URL names no host path: neither its colon-separated parts nor
// its query leave the spec unresolved or protect anything.
func TestSpecPathReferencesURLValuesAreNotPathLists(t *testing.T) {
	for _, spec := range []string{
		"env:\n  - API_URL=https://example.com/v1?format=json\nstages:\n  - cmd: nightly\n",
		"env:\n  - API_URL=http://[::1]:8080/v1\nstages:\n  - cmd: nightly\n",
		"stages:\n  - cmd: curl API_URL=https://example.com/v1?format=json\n",
		"env:\n  - API_URL=https://example.invalid/v1?pattern=/assets/*.js\nstages:\n  - cmd: nightly\n",
		"stages:\n  - cmd: curl --url=https://example.invalid/v1?pattern=/assets/*.js\n",
		"stages:\n  - cmd: curl --url=https://example.invalid/?redirect=/work/workspace-bin/nightly\n",
	} {
		refs, unresolved, err := specPathReferences(spec, "s", "d", nil, stagehandFields, noentry.Guard{})
		if err != nil || len(unresolved) != 0 || len(refs) != 0 {
			t.Errorf("%q: refs = %+v, unresolved = %q, err = %v; want none", spec, refs, unresolved, err)
		}
	}
}

// A local file URL names its path, and a *PATH value is a path list even
// when an entry looks like a URL (bin://work/x is bin then //work/x).
func TestSpecPathReferencesFileURLsAndPathListsProtect(t *testing.T) {
	for _, spec := range []string{
		"stages:\n  - cmd: curl --url=file:///work/workspace-bin/nightly\n",
		"env:\n  - SOURCE=file://localhost/work/workspace-bin/nightly\nstages:\n  - cmd: nightly\n",
		"env:\n  - PATH=bin://work/workspace-bin\nstages:\n  - cmd: nightly\n",
		"env:\n  MODEL_PATH: 'file://localhost/work/workspace-bin/model'\nstages:\n  - cmd: nightly\n",
		"stages:\n  - cmd: nightly file:///\n  - cmd: curl file:///work/workspace-bin/x\n",
	} {
		refs, unresolved, err := specPathReferences(spec, "s", "d", nil, stagehandFields, noentry.Guard{})
		if err != nil || len(unresolved) != 0 {
			t.Fatalf("%q: unresolved = %q, err = %v", spec, unresolved, err)
		}
		if !slices.ContainsFunc(refs, func(ref Reference) bool { return strings.HasPrefix(ref.Path, "/work/workspace-bin") }) {
			t.Errorf("%q: refs = %+v, want /work/workspace-bin", spec, refs)
		}
	}
}

// An env-map value is passed intact: punctuation inside a file URL is
// part of its path, and an option string is still read word by word. A
// URL-spelled value also splits as an unquoted expansion does: on blanks
// only. want "" means complete evidence is all that is required.
func TestSpecPathReferencesEnvMapValues(t *testing.T) {
	for spec, want := range map[string]string{
		"env:\n  SOURCE: 'file:///work/workspace-bin/model&current/input'\nstages:\n  - cmd: nightly\n":                     "/work/workspace-bin/model&current/input",
		"env:\n  SOURCE: \"file:///work/workspace-bin/it's (1)/input\"\nstages:\n  - cmd: nightly\n":                        "/work/workspace-bin/it's (1)/input",
		"env:\n  RSYNC_ARGS: '--log-file=/work/backup.log --exclude=*.tmp'\nstages:\n  - cmd: nightly\n":                    "/work/backup.log",
		"env:\n  CURL_ARGS: 'file:///tmp/source --output /work/out/result'\nstages:\n  - cmd: curl -q $CURL_ARGS\n":         "/work/out/result",
		"env:\n  - CURL_ARGS=file:///tmp/source --output /work/out/result\nstages:\n  - cmd: curl -q $CURL_ARGS\n":          "/work/out/result",
		"env:\n  CURL_ARGS: 'file:///tmp/source --output /work/out&archive/result'\nstages:\n  - cmd: curl -q $CURL_ARGS\n": "/work/out&archive/result",
		"env:\n  CURL_ARGS: \"file:///tmp/source --output /work/non\u00a0breaking/result\"\nstages:\n  - cmd: fetch-all\n":  "/work/non\u00a0breaking/result",
		"env:\n  - SOURCE=file:///work/literal file:/input\nstages:\n  - cmd: nightly\n":                                    "/work/literal file:/input",
		"env:\n  SOURCE: 'file:///work/literal file:/input'\nstages:\n  - cmd: nightly\n":                                   "/work/literal file:/input",
		"env:\n  - API_URL=https://example.invalid/v1?format=json&pattern=/assets/*.js\nstages:\n  - cmd: nightly\n":        "",
		"env:\n  API_URL: \"\\thttps://example.invalid/v1?pattern=/assets/*.js\"\nstages:\n  - cmd: nightly\n":              "",
	} {
		refs, unresolved, err := specPathReferences(spec, "s", "d", nil, stagehandFields, noentry.Guard{})
		if err != nil || len(unresolved) != 0 {
			t.Fatalf("%q: unresolved = %q, err = %v", spec, unresolved, err)
		}
		if want != "" && !slices.ContainsFunc(refs, func(ref Reference) bool { return ref.Path == want }) {
			t.Errorf("%q: refs = %+v, want %s", spec, refs, want)
		}
	}
}

// File URL forms curl reads locally protect their path; decoded bytes are
// literal, never a glob; an env map PATH is a path list like PATH=...
func TestSpecPathReferencesLocalFileURLForms(t *testing.T) {
	for spec, want := range map[string]string{
		"stages:\n  - cmd: curl file://127.0.0.1/work/workspace-bin/nightly\n":  "/work/workspace-bin/nightly",
		"stages:\n  - cmd: curl file:/work/workspace-bin/nightly\n":             "/work/workspace-bin/nightly",
		"stages:\n  - cmd: curl file:///work/workspace-bin/a%3Fb\n":             "/work/workspace-bin/a?b",
		"env:\n  PATH: 'bin://work/workspace-bin'\nstages:\n  - cmd: nightly\n": "/work/workspace-bin",
	} {
		refs, unresolved, err := specPathReferences(spec, "s", "d", nil, stagehandFields, noentry.Guard{})
		if err != nil || len(unresolved) != 0 {
			t.Errorf("%q: unresolved = %q, err = %v", spec, unresolved, err)
			continue
		}
		if !slices.ContainsFunc(refs, func(ref Reference) bool { return ref.Path == want }) {
			t.Errorf("%q: refs = %+v, want %s", spec, refs, want)
		}
	}
}

// A path spelled through a symlink protects where the kernel lands, with
// a ".." applied after the symlink is followed.
func TestSpecPathReferencesFollowSymlinks(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	checkout := filepath.Join(base, "checkout")
	if err := os.MkdirAll(filepath.Join(checkout, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(checkout, "input"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(base, "outside")
	if err := os.Mkdir(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(checkout, filepath.Join(outside, "alias")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(checkout, "sub"), filepath.Join(outside, "current")); err != nil {
		t.Fatal(err)
	}
	for _, spec := range []string{
		"stages:\n  - cmd: curl --url=" + fileURL(outside+"/alias/input") + "\n",
		"stages:\n  - cmd: curl " + fileURL(outside+"/current") + "/%2e%2e/input\n",
		fmt.Sprintf("stages:\n  - cmd: %q\n", "cat '"+outside+"/alias/input'"),
	} {
		refs, unresolved, err := specPathReferences(spec, "s", "d", nil, stagehandFields, noentry.Guard{})
		if strings.Contains(spec, "%2e") {
			// Readers remove dot segments in their own order: unknown.
			if err != nil || len(unresolved) == 0 {
				t.Errorf("%q: unresolved = %q, err = %v; want unresolved", spec, unresolved, err)
			}
			continue
		}
		if err != nil || len(unresolved) != 0 {
			t.Errorf("%q: unresolved = %q, err = %v", spec, unresolved, err)
			continue
		}
		if !slices.ContainsFunc(refs, func(ref Reference) bool { return ref.Path == filepath.Join(checkout, "input") }) {
			t.Errorf("%q: refs = %+v, want %s", spec, refs, filepath.Join(checkout, "input"))
		}
	}
	// File URLs with dot or empty segments are read differently by
	// different readers (curl drops "x//.." on the encoded path): unknown.
	for _, suffix := range []string{"/current/%2e%2e/../input", "/alias//../input", "/current/./input"} {
		spec := "stages:\n  - cmd: curl " + fileURL(outside) + suffix + "\n"
		if _, unresolved, err := specPathReferences(spec, "s", "d", nil, stagehandFields, noentry.Guard{}); err != nil || len(unresolved) == 0 {
			t.Errorf("%q: unresolved = %q, err = %v; want unresolved", spec, unresolved, err)
		}
	}
	// A spelling that cleans to / can still land in the checkout through
	// a symlink: deep -> checkout/x/x/..., then as many ".." as deep has
	// components.
	deep := filepath.Join(outside, "deep")
	n := len(strings.Split(strings.Trim(deep, "/"), "/"))
	target := filepath.Join(append([]string{checkout}, slices.Repeat([]string{"x"}, n)...)...)
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, deep); err != nil {
		t.Fatal(err)
	}
	spelled := deep + strings.Repeat("/..", n)
	if filepath.Clean(spelled) != "/" {
		t.Fatalf("fixture spelling %s cleans to %s, want /", spelled, filepath.Clean(spelled))
	}
	spec := fmt.Sprintf("stages:\n  - cmd: %q\n", "cd -P '"+spelled+"' && ./run.sh")
	refs, unresolved, err := specPathReferences(spec, "s", "d", nil, stagehandFields, noentry.Guard{})
	if err != nil || len(unresolved) != 0 {
		t.Fatalf("%q: unresolved = %q, err = %v", spec, unresolved, err)
	}
	if !slices.ContainsFunc(refs, func(ref Reference) bool { return ref.Path == checkout }) {
		t.Errorf("%q: refs = %+v, want %s", spec, refs, checkout)
	}
	for _, ref := range refs {
		if ref.Path == "" {
			t.Errorf("%q: empty reference in %+v", spec, refs)
		}
	}
}

// fileURL spells path as a file:// URL with every segment escaped, so a
// temporary directory named with % or spaces stays the same directory.
func fileURL(path string) string {
	return "file://" + (&url.URL{Path: path}).EscapedPath()
}

// Seeded property pass over network URL, file URL and PATH values in env
// lists and commands: network URLs never leave the spec unresolved or
// protect a path, and the file URL and PATH directories mixed in are
// always protected.
func TestSpecPathReferencesURLProperty(t *testing.T) {
	rng := rand.New(rand.NewPCG(2026, 12))
	schemes := []string{"https", "http", "s3", "git+ssh", "ftp", "redis"}
	hosts := []string{"example.invalid", "[::1]", "[::1]:8080", "user:pw@host:22", "10.0.0.1:9000"}
	pieces := []string{"/v1", "/assets/*.js", "?pattern=/assets/*.js", "?redirect=/work/elsewhere/nightly", "#/x", "?a=b=c", "/x:y", "/[a]", "?q=*", "/a%20b"}
	pick := func(list []string) string { return list[rng.IntN(len(list))] }
	for i := range 400 {
		remote := pick(schemes) + "://" + pick(hosts)
		for range rng.IntN(4) {
			remote += pick(pieces)
		}
		dir := fmt.Sprintf("/work/ws%d", i)
		var local string
		switch rng.IntN(4) {
		case 0:
			local = "SOURCE=file://" + dir + "/f"
		case 1:
			local = "PATH=/usr/bin:" + dir
		case 2:
			local = "PATH=bin:/" + dir
		default:
			local = "LD_LIBRARY_PATH=bin:/" + dir
		}
		var spec string
		if rng.IntN(2) == 0 {
			spec = fmt.Sprintf("env:\n  - %q\n  - %q\nstages:\n  - cmd: nightly\n", "API_URL="+remote, local)
		} else {
			spec = fmt.Sprintf("stages:\n  - cmd: %q\n", "curl --url='"+remote+"' && env '"+local+"' nightly")
		}
		refs, unresolved, err := specPathReferences(spec, "s", "d", nil, stagehandFields, noentry.Guard{})
		if err != nil || len(unresolved) != 0 {
			t.Fatalf("%q: unresolved = %q, err = %v", spec, unresolved, err)
		}
		protected := false
		for _, ref := range refs {
			switch {
			case ref.Path == dir || ref.Path == dir+"/f":
				protected = true
			case ref.Path == "/usr/bin", ref.Path == "/usr/bin:"+dir:
			default:
				t.Fatalf("%q: unexpected reference %s", spec, ref.Path)
			}
		}
		if !protected {
			t.Fatalf("%q: refs = %+v, want %s", spec, refs, dir)
		}
	}
}

// An unknown URL scheme reaches something unknown: the spec is unresolved.
func TestSpecPathReferencesUnknownURLIsUnresolved(t *testing.T) {
	for _, spec := range []string{
		"stages:\n  - cmd: fetch --src=vault://work/workspace-bin\n",
		"env:\n  - SRC=file://fileserver/work/workspace-bin\nstages:\n  - cmd: nightly\n",
		"stages:\n  - cmd: open file:relative/x\n",
		"stages:\n  - cmd: curl file://[::1]/work/workspace-bin\n",
		"stages:\n  - cmd: curl 'file:///work/{workspace-bin,other}/input'\n",
		"stages:\n  - cmd: curl 'file:///work/[a-b]/input'\n",
		"stages:\n  - cmd: curl 'file:///work/text?rev=1/input'\n",
		"stages:\n  - cmd: curl 'file:///work/text#frag'\n",
		"env:\n  MODEL_PATH: 'file://localhost/work/{a,b}/input'\nstages:\n  - cmd: nightly\n",
		"stages:\n  - cmd: node read.js 'file:///work/a\\\\..\\\\checkout/input'\n",
		"stages:\n  - cmd: \"node read.js 'file:///work/a\\t/input'\"\n",
		"env:\n  MODEL_PATH: \"\\tfile://localhost/work/workspace-bin/x\"\nstages:\n  - cmd: nightly\n",
		"env:\n  - \"SOURCE=fi\\tle://localhost/work/workspace-bin/x\"\nstages:\n  - cmd: nightly\n",
		"env:\n  CURL_ARGS: 'file:///work/model name file:///input'\nstages:\n  - cmd: fetch-all\n",
		"env:\n  - CURL_ARGS=file:///work/model name file:///input\nstages:\n  - cmd: fetch-all\n",
		"env:\n  CURL_ARGS: 'file:///tmp/source file:///tmp/source2'\nstages:\n  - cmd: fetch-all\n",
	} {
		if _, unresolved, err := specPathReferences(spec, "s", "d", nil, stagehandFields, noentry.Guard{}); err != nil || len(unresolved) == 0 {
			t.Errorf("%q: unresolved = %q, err = %v; want unresolved", spec, unresolved, err)
		}
	}
}

// Seeded property pass (jarvis 603644): whatever spelling and delivery a
// spec uses to reach a live workspace (plain, through a symlink, "..",
// file URLs, quotes, env maps and lists, PATH, sh -c, URLs around it),
// the workspace is protected or the spec is unresolved. Never neither.
func TestSpecPathReferencesNeverHideAWorkspace(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ws := filepath.Join(base, "work space", "checkout")
	for _, dir := range []string{filepath.Join(ws, "sub"), filepath.Join(base, "links")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(ws, "run.sh"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(base, "links", "alias")
	current := filepath.Join(base, "links", "current")
	for link, target := range map[string]string{alias: ws, current: filepath.Join(ws, "sub")} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	rng := rand.New(rand.NewPCG(603644, 2026))
	pick := func(list []string) string { return list[rng.IntN(len(list))] }
	paths := []string{ws + "/run.sh", alias + "/run.sh", current + "/../run.sh", ws, alias, current + "/.."}
	// Dot-free spellings: a file URL with dot segments is unknown on purpose.
	plain := []string{ws + "/run.sh", alias + "/run.sh", ws, alias}
	noise := []string{"", "cd /tmp && ", "curl https://example.invalid/?x=1 && ", "API=https://h/v1?q=/a/*.js "}
	unresolvedCases := 0
	for i := range 400 {
		path := pick(paths)
		url := strings.Replace(fileURL(pick(plain)), "file://", pick([]string{"file://", "file://localhost", "file://127.0.0.1", "file:"}), 1)
		var spec string
		switch rng.IntN(8) {
		case 0:
			spec = fmt.Sprintf("stages:\n  - cmd: %q\n", pick(noise)+"bash '"+path+"'")
		case 1:
			spec = fmt.Sprintf("stages:\n  - cmd: %q\n", pick(noise)+`bash "`+path+`"`)
		case 2:
			spec = fmt.Sprintf("env:\n  WS: %q\nstages:\n  - cmd: %q\n", path, pick(noise)+`bash "$WS"`)
		case 3:
			spec = fmt.Sprintf("env:\n  - %q\nstages:\n  - cmd: %q\n", "WS="+path, pick(noise)+`bash "${WS}/x"`)
		case 4:
			spec = fmt.Sprintf("env:\n  - %q\nstages:\n  - cmd: run.sh\n", "PATH=/usr/bin:"+path)
		case 5:
			spec = fmt.Sprintf("stages:\n  - cmd: %q\n", pick(noise)+"curl '--url="+url+"'")
		case 6:
			spec = fmt.Sprintf("env:\n  - %q\nstages:\n  - cmd: nightly\n", "SRC="+url)
		default:
			spec = fmt.Sprintf("stages:\n  - cmd: %q\n", pick(noise)+`sh -c "cat '`+path+`'"`)
		}
		refs, unresolved, err := specPathReferences(spec, "s", "d", nil, stagehandFields, noentry.Guard{})
		if err != nil {
			t.Fatalf("%q: %v", spec, err)
		}
		if len(unresolved) > 0 {
			unresolvedCases++
			t.Logf("case %d %q: unresolved %q", i, spec, unresolved)
			continue
		}
		if !slices.ContainsFunc(refs, func(ref Reference) bool { return core.PathWithin(ref.Path, ws) }) {
			t.Fatalf("case %d %q: refs = %+v, want protection of %s", i, spec, refs, ws)
		}
	}
	// Every generated form is resolvable: a pass that only went unresolved
	// would prove nothing.
	if unresolvedCases != 0 {
		t.Fatalf("%d of 400 cases were unresolved, want 0", unresolvedCases)
	}
}

// A stagehand agent prompt and a pipeline description are text for an
// agent or a person, never run by a shell (live 2026-12-03:
// orgstudio-video.yaml's prompt made every stale-report reply fail
// closed). They are not read at all: their backticks, $ and NAME=value
// words neither leave the spec unresolved nor set a variable, and paths
// written in them protect nothing. The shell fields around them still
// count.
func TestSpecPathReferencesIgnoresStagehandProse(t *testing.T) {
	spec := "stages:\n" +
		"  - cmd: bash \"$OUT/run.sh\" \"$description/x.sh\" /work/cmd-dir/run.sh\n" +
		"  - agent: omp\n" +
		"    prompt: |\n" +
		"      Read `edit-inputs.json` (TikTok/Reels): `final_state`/`role`, the shot's last frame.\n" +
		"      OUT=/work/from-prose isn't a variable; neither is $(date)/x or `hook`/y.\n" +
		"      Compare with \"/work/prose-quoted/rules.md\" and /work/prose-bare/rules.md.\n" +
		"description: /work/from-description\n"
	refs, unresolved, err := specPathReferences(spec, "s", "d", nil, stagehandFields, noentry.Guard{})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(unresolved, []string{"$OUT/run.sh", "$description/x.sh"}) {
		t.Fatalf("unresolved = %q, want only the command's $OUT/run.sh and $description/x.sh", unresolved)
	}
	var paths []string
	for _, ref := range refs {
		paths = append(paths, ref.Path)
	}
	if !slices.Equal(paths, []string{"/work/cmd-dir/run.sh"}) {
		t.Fatalf("references = %q, want only the command's /work/cmd-dir/run.sh", paths)
	}
}

// An env map entry is an environment variable whatever its name: one named
// like a prose field still sets the variable a command uses.
func TestSpecPathReferencesEnvEntryNamedLikeProseIsAVariable(t *testing.T) {
	spec := "env:\n  description: /work/env-desc\nstages:\n  - cmd: bash \"$description/run.sh\"\n"
	refs, unresolved, err := specPathReferences(spec, "s", "d", nil, stagehandFields, noentry.Guard{})
	if err != nil || len(unresolved) != 0 {
		t.Fatalf("unresolved = %q, err = %v", unresolved, err)
	}
	for _, ref := range refs {
		if ref.Path == "/work/env-desc/run.sh" {
			return
		}
	}
	t.Fatalf("env entry not used as a variable: %+v", refs)
}

// A path built from a value the spec does not state may point anywhere,
// ".." included, so no literal prefix bounds it: the collector must treat
// the whole source as unknown rather than as "no paths".
func TestSpecPathReferencesReportsUnresolvablePaths(t *testing.T) {
	for _, spec := range []string{
		`cmd: bash "$UNSET_DIR/run.sh"`,
		`cmd: ls /work/runs/$(date +%F)/out`,
		`cmd: bash "/work/$UNSET/../../pipelines/run.sh"`,
	} {
		_, unresolved, err := specPathReferences(spec+"\n", "s", "d", nil, nil, noentry.Guard{})
		if err != nil {
			t.Fatal(err)
		}
		if len(unresolved) == 0 {
			t.Errorf("%s: unresolvable path not reported", spec)
		}
	}
}

// Reviews of #166 rounds 4 and 5: expansions beyond the result cap, or a
// variable with more values than recorded, must never drop a candidate
// silently, nor fall back to a literal prefix that ".." can escape: the word
// is unresolved.
func TestSpecPathReferencesNeverTruncatesExpansions(t *testing.T) {
	for name, spec := range map[string]string{
		"cap":     `cmd: A=a0; A=a1; A=a2; A=a3; B=b0; B=b1; B=b2; B=b3; bash "/work/${A:-fa}-${B:-fb}/run.sh"`,
		"values":  `cmd: X=1; X=2; X=3; X=4; X=5; X=6; X=7; X=8; X=9; bash "/work/x$X/run.sh"`,
		"escapes": `cmd: A=a0; A=a1; A=a2; A=a3; B=b0; B=b1; B=b2; B=b3; bash "/work/${A:-fa}-${B:-fb}/../../pipelines/run.sh"`,
	} {
		_, unresolved, err := specPathReferences(spec+"\n", "s", "d", nil, nil, noentry.Guard{})
		if err != nil {
			t.Fatal(err)
		}
		if len(unresolved) == 0 {
			t.Fatalf("%s: over-limit expansion was not reported unresolved", name)
		}
	}
}

// Post-merge review of #166: a shell expands globs, braces and a leading ~
// in a command's paths, so a pattern naming an existing directory protects
// it. A pattern that cannot be expanded safely is unresolved.
func TestSpecPathReferencesExpandsPathnames(t *testing.T) {
	dir := t.TempDir()
	pipelines := filepath.Join(dir, "work", "pipelines")
	if err := os.MkdirAll(pipelines, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pipelines, "run.sh"), []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", dir)
	for _, cmd := range []string{
		"bash " + dir + "/work/{pipelines,elsewhere}/run.sh",
		"bash ~/work/pipelines/run.sh",
	} {
		refs, unresolved, err := specPathReferences("cmd: "+cmd+"\n", "s", "d", nil, nil, noentry.Guard{})
		if err != nil || len(unresolved) != 0 {
			t.Fatalf("%s: err=%v unresolved=%q", cmd, err, unresolved)
		}
		found := false
		for _, ref := range refs {
			found = found || ref.Path == filepath.Join(pipelines, "run.sh")
		}
		if !found {
			t.Errorf("%s: %s not protected: %+v", cmd, pipelines, refs)
		}
	}
	// Text that is not a path, however brace-rich, is not a candidate.
	if _, unresolved, err := specPathReferences(`cmd: echo '[{id:1,q:What {id:2}' --flag={x`+"\n", "s", "d", nil, nil, noentry.Guard{}); err != nil || len(unresolved) != 0 {
		t.Errorf("non-path text reported unresolved: err=%v %q", err, unresolved)
	}
	// Quoting is gone before expansion, so the literal word must stay a
	// candidate: a quoted '/work/{a,b}' names that directory itself.
	literal := filepath.Join(dir, "work", "{a,b}")
	refs, _, _ := specPathReferences("cmd: bash '"+literal+"/run.sh'\n", "s", "d", nil, nil, noentry.Guard{})
	keptLiteral := false
	for _, ref := range refs {
		keptLiteral = keptLiteral || ref.Path == filepath.Join(literal, "run.sh")
	}
	if !keptLiteral {
		t.Errorf("literal brace path dropped: %+v", refs)
	}
	// Globs are never resolved: any glob character in a path word blocks.
	for _, cmd := range []string{
		"bash " + dir + "/work/pipeline[s]/run.sh",
		"bash " + dir + "/work/pipelines*/run.sh",
		"bash " + dir + "/work/pipeline?/run.sh",
		"bash " + dir + "/work/pipe\\[l]ines/run.sh",
		"bash '" + dir + "/work/pipeline?/run.sh'",
		"bash " + dir + "/work/{a,{b,c}}/run.sh",
		"bash " + dir + "/work/{1..3}/run.sh",
		"bash " + dir + "/work/pipeline[!b]/run.sh",
		"bash " + dir + "/work/pipeline[^b]/run.sh",
		"bash " + dir + "/work/[[:alpha:]]ipelines/run.sh",
		"bash " + dir + "/work/[[=p=]]ipelines/run.sh",
		"bash " + dir + "/work/[[.p.]]ipelines/run.sh",
		"bash " + dir + "/work/[]p]ipelines/run.sh",
		"bash ~no-such-user-janitor/pipelines/run.sh",
		"bash ~+/pipelines/run.sh",
	} {
		_, unresolved, err := specPathReferences("cmd: "+cmd+"\n", "s", "d", nil, nil, noentry.Guard{})
		if err != nil || len(unresolved) == 0 {
			t.Errorf("%s: not reported unresolved (err=%v)", cmd, err)
		}
	}
}

// ~user takes that account's home from the user database, as a shell does.
func TestSpecPathReferencesExpandsNamedUserHome(t *testing.T) {
	account, err := user.Current()
	if err != nil || !filepath.IsAbs(account.HomeDir) {
		t.Skip("no current user home")
	}
	refs, unresolved, err := specPathReferences("cmd: bash ~"+account.Username+"/pipelines/run.sh\n", "s", "d", nil, nil, noentry.Guard{})
	if err != nil || len(unresolved) != 0 {
		t.Fatalf("err=%v unresolved=%q", err, unresolved)
	}
	want := filepath.Join(account.HomeDir, "pipelines", "run.sh")
	for _, ref := range refs {
		if ref.Path == want {
			return
		}
	}
	t.Fatalf("~%s/pipelines/run.sh did not resolve to %s: %+v", account.Username, want, refs)
}

// Stagehand sets $STAGEHAND_WORK to <state>/runs/<run id>/work: expanding it
// with the placeholder lets the collector fold the reference into
// <state>/runs. A literal ".." that leaves that directory is still visible.
func TestSpecPathReferencesUsesRunnerVariables(t *testing.T) {
	runtime := map[string]string{
		"STAGEHAND_WORK":   "/state/runs/" + stagehandRunPlaceholder + "/work",
		"STAGEHAND_RUN_ID": stagehandRunPlaceholder,
	}
	refs, unresolved, err := specPathReferences("cmd: tool --out \"$STAGEHAND_WORK/rows.json\"\n", "s", "d", runtime, nil, noentry.Guard{})
	if err != nil || len(unresolved) != 0 {
		t.Fatalf("err=%v unresolved=%q", err, unresolved)
	}
	if len(refs) == 0 || refs[0].Path != "/state/runs/"+stagehandRunPlaceholder+"/work/rows.json" {
		t.Fatalf("run work path not expanded: %+v", refs)
	}
	refs, unresolved, _ = specPathReferences("cmd: tool --run \"$STAGEHAND_RUN_ID\" --log \"/state/runs/$STAGEHAND_RUN_ID/log\"\n", "s", "d", runtime, nil, noentry.Guard{})
	if len(unresolved) != 0 {
		t.Fatalf("run id reported unresolved: %q", unresolved)
	}
	refs, _, _ = specPathReferences("cmd: cat \"$STAGEHAND_WORK/../../../etc/x\"\n", "s", "d", runtime, nil, noentry.Guard{})
	if len(refs) == 0 || refs[0].Path != "/state/etc/x" {
		t.Fatalf("escape from the run directory not visible after Clean: %+v", refs)
	}
}

// Review of #167: references folded into <state>/runs must protect every
// run below it, and a stagehand state directory with a space in its path is
// still a path. A one-line command in a cmd field is not one long path.
func TestStagehandRunReferencesProtectRunsAndSurviveSpaces(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "stagehand state")
	specs := filepath.Join(root, "specs")
	if err := os.MkdirAll(specs, 0o700); err != nil {
		t.Fatal(err)
	}
	spec := "stages:\n  - cmd: /usr/bin/tool --out \"$STAGEHAND_WORK/rows.json\" --run \"$STAGEHAND_RUN_ID\"\n"
	if err := os.WriteFile(filepath.Join(specs, "p.yaml"), []byte(spec), 0o600); err != nil {
		t.Fatal(err)
	}
	opts := &Options{ServiceSources: ServiceSources{StagehandDirs: []string{specs}, StagehandStateDir: state}}
	report := &core.CollectorReport{Status: core.CollectorRan}
	refs := gatherStagehand(context.Background(), opts, report)
	if report.Status != core.CollectorRan || report.Unknowns != 0 {
		t.Fatalf("spec should resolve completely: %+v", report)
	}
	runs := filepath.Join(state, "runs")
	var folded *Reference
	for i := range refs {
		if refs[i].Path == runs {
			folded = &refs[i]
		}
	}
	if folded == nil {
		t.Fatalf("run work path with a space in the state dir was dropped: %+v", refs)
	}
	entries := []core.Entry{{Path: runs}, {Path: filepath.Join(runs, "42")}, {Path: filepath.Join(runs, "42", "work")}}
	attachReferences(entries, []Reference{*folded}, time.Now())
	for _, entry := range entries {
		if !entry.Protected() {
			t.Errorf("%s not protected by the folded run reference", entry.Path)
		}
	}
}

// writeStagehandSpec writes one spec into a fresh spec directory and returns
// collector options reading it, with a fresh state directory and the
// default walk budgets.
func writeStagehandSpec(t *testing.T, spec string, roots []string) *Options {
	t.Helper()
	specs := t.TempDir()
	if err := os.WriteFile(filepath.Join(specs, "p.yaml"), []byte(spec), 0o600); err != nil {
		t.Fatal(err)
	}
	return &Options{Services: true, Limits: Limits{CommandTimeout: 10 * time.Second, DeepSizeMaxEntries: 1000, DeepSizeMaxDepth: 16},
		ServiceSources: ServiceSources{StagehandDirs: []string{specs}, StagehandStateDir: t.TempDir(), InventoryRoots: roots}}
}

// stagehandTree makes an inventory root holding each directory and symlink
// (name -> target, both relative to the root) and returns the root.
func stagehandTree(t *testing.T, dirs []string, links map[string]string) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root = filepath.Join(root, "inventory")
	for _, dir := range append([]string{"."}, dirs...) {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for name, target := range links {
		if err := os.Symlink(filepath.Join(root, target), filepath.Join(root, name)); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// docsReferenceSpec is the collect stage of
// /etc/stagehand/pipelines/docs-reference.yaml, its results directory
// (/root/fleet-tools/state/enyo-docs/tests-bc/results there) replaced by
// results.
func docsReferenceSpec(results string) string {
	return "stages:\n  - id: collect\n    needs: [research]\n    cmd: >-\n      /bin/cp \"$STAGEHAND_WORK/decisions.json\"\n      \"" + results + "/decisions-$STAGEHAND_RUN_ID.json\"\n    timeout: 1m\n"
}

// A stage that copies its result out of the run directory into a file
// named by the run id protects the directory above that file as a subtree,
// when that directory provably holds every run's file, instead of leaving
// the whole services collector partial.
func TestStagehandRunPathOutsideRunsProtectsStaticPrefix(t *testing.T) {
	cases := map[string]struct {
		dirs []string
		spec func(root string) string
		rel  string
	}{
		"cp into results": {[]string{"x/results/old"}, func(root string) string {
			return "stages:\n  - cmd: /bin/cp \"$STAGEHAND_WORK/decisions.json\" \"" + root + "/x/results/decisions-$STAGEHAND_RUN_ID.json\"\n"
		}, "x/results"},
		"docs-reference": {[]string{"enyo-docs/tests-bc/results"}, func(root string) string {
			return docsReferenceSpec(root + "/enyo-docs/tests-bc/results")
		}, "enyo-docs/tests-bc/results"},
		"results not created yet": {[]string{"enyo-docs/tests-bc"}, func(root string) string {
			return docsReferenceSpec(root + "/enyo-docs/tests-bc/results")
		}, "enyo-docs/tests-bc/results"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			root := stagehandTree(t, tc.dirs, nil)
			prefix := filepath.Join(root, tc.rel)
			refs, report := gatherServiceReferences(context.Background(), writeStagehandSpec(t, tc.spec(root), []string{root}))
			if report.Status != core.CollectorRan || report.Unknowns != 0 {
				t.Fatalf("services collector should run completely: %+v", report)
			}
			var found *Reference
			for i := range refs {
				if refs[i].Path == prefix {
					found = &refs[i]
				}
			}
			if found == nil || !found.Subtree || !strings.Contains(found.Detail, "cmd") {
				t.Fatalf("static prefix %s not protected as a subtree naming its key: %+v", prefix, refs)
			}
			entries := []core.Entry{{Path: filepath.Join(prefix, "decisions-7.json")}, {Path: filepath.Join(filepath.Dir(prefix), "other")}}
			attachReferences(entries, refs, time.Now())
			if !entries[0].Protected() || !hasProtection(entries[0], core.ProtectServiceReference) {
				t.Errorf("%s inside the results directory is not protected: %+v", entries[0].Path, entries[0])
			}
			if entries[1].Protected() {
				t.Errorf("unrelated %s is protected: %+v", entries[1].Path, entries[1])
			}
		})
	}
}

// A run-dependent path whose static prefix cannot be shown to contain it
// leaves the source unknown, as before: a prefix that is an inventory root,
// an ancestor of one or a filesystem root (protecting it would freeze
// everything), and any symlink on or below the prefix (the run-dependent
// component may name it, and its target gets no protection).
func TestStagehandRunPathOutsideRunsFailsClosedWithoutContainment(t *testing.T) {
	cases := map[string]struct {
		dirs  []string
		links map[string]string
		path  string // below the inventory root
		// cmd, when set, is the whole spec line: @ stands for the
		// inventory root, and ~ for its parent (HOME).
		cmd   string
		roots func(root string) []string
		// scanned, when set, are this run's collection roots, and
		// observed the policy's category roots.
		scanned  func(root string) []string
		observed func(root string) []string
		limit    int
	}{
		"prefix is a root":              {path: "d-$STAGEHAND_RUN_ID.json", dirs: []string{"results"}},
		"prefix is an ancestor":         {path: "x/d-$STAGEHAND_RUN_ID.json", dirs: []string{"x/results"}, roots: func(root string) []string { return []string{root + "/x/results"} }},
		"filesystem root":               {path: "/d-$STAGEHAND_RUN_ID.json"},
		"no roots known":                {path: "x/d-$STAGEHAND_RUN_ID.json", dirs: []string{"x"}, roots: func(string) []string { return nil }},
		"missing, ancestor is the root": {path: "x/results/d-$STAGEHAND_RUN_ID.json"},
		"symlinked prefix": {path: "alias-results/decisions-$STAGEHAND_RUN_ID.json", dirs: []string{"real-results"},
			links: map[string]string{"alias-results": "real-results"}},
		"symlink below prefix": {path: "per-run/$STAGEHAND_RUN_ID/data", dirs: []string{"per-run", "real-results"},
			links: map[string]string{"per-run/7": "real-results"}},
		"symlinked ancestor of a missing prefix": {path: "alias/results/d-$STAGEHAND_RUN_ID.json", dirs: []string{"real"},
			links: map[string]string{"alias": "real"}},
		// Lexically alias/../results is <root>/results, which exists and
		// holds no symlink; the kernel writes to actual-parent/results.
		"dot-dot after a symlink": {path: "alias/../results/decisions-$STAGEHAND_RUN_ID.json", dirs: []string{"actual-parent/child", "results"},
			links: map[string]string{"alias": "actual-parent/child"}},
		// The same through a leading ~, a variable's value, and a "."
		// component: each is cleaned away before the path is checked.
		"tilde, dot-dot after a symlink": {cmd: "cmd: /bin/cp a ~/inventory/alias/../results/decisions-$STAGEHAND_RUN_ID.json\n",
			dirs: []string{"actual-parent/child", "results"}, links: map[string]string{"alias": "actual-parent/child"}},
		"variable value with dot-dot": {cmd: "cmd: D=@/alias/.. /bin/cp a \"$D/results/decisions-$STAGEHAND_RUN_ID.json\"\n",
			dirs: []string{"actual-parent/child", "results"}, links: map[string]string{"alias": "actual-parent/child"}},
		"tilde, dot component":       {cmd: "cmd: /bin/cp a ~/./inventory/results/decisions-$STAGEHAND_RUN_ID.json\n", dirs: []string{"results"}},
		"walk past the entry budget": {path: "x/results/d-$STAGEHAND_RUN_ID.json", dirs: []string{"x/results/a", "x/results/b"}, limit: 1},
		// Post-merge review of #223: the prefix is real, but the inventory
		// spells it through alias, so a subtree reference on real/...
		// would not match the entries it observes as alias/....
		"inventory root through an alias": {path: "real/inventory/results/decisions-$STAGEHAND_RUN_ID.json",
			dirs: []string{"real/inventory/results"}, links: map[string]string{"alias": "real"},
			roots: func(root string) []string { return []string{root + "/alias/inventory"} }},
		"scanned root through an alias": {path: "real/inventory/results/decisions-$STAGEHAND_RUN_ID.json",
			dirs: []string{"real/inventory/results"}, links: map[string]string{"alias": "real"},
			scanned: func(root string) []string { return []string{root + "/alias/inventory"} }},
		"category root through an alias": {path: "real/inventory/results/decisions-$STAGEHAND_RUN_ID.json",
			dirs: []string{"real/inventory/results"}, links: map[string]string{"alias": "real"},
			observed: func(root string) []string { return []string{root + "/alias/inventory"} }},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			root := stagehandTree(t, tc.dirs, tc.links)
			path := tc.path
			if !strings.HasPrefix(path, "/") {
				path = root + "/" + path
			}
			roots := []string{root}
			if tc.roots != nil {
				roots = tc.roots(root)
			}
			spec := "cmd: /bin/cp a \"" + path + "\"\n"
			if tc.cmd != "" {
				t.Setenv("HOME", filepath.Dir(root))
				spec = strings.ReplaceAll(tc.cmd, "@", root)
			}
			opts := writeStagehandSpec(t, spec, roots)
			if tc.limit > 0 {
				opts.Limits.DeepSizeMaxEntries = tc.limit
			}
			if tc.scanned != nil {
				for _, path := range tc.scanned(root) {
					opts.Roots = append(opts.Roots, RootSpec{Path: path, MaxDepth: 1})
				}
			}
			if tc.observed != nil {
				opts.ServiceSources.ObservedRoots = tc.observed(root)
			}
			refs, report := gatherServiceReferences(context.Background(), opts)
			if report.Status == core.CollectorRan || report.Unknowns == 0 {
				t.Fatalf("unproven run-dependent prefix must leave services partial: %+v %+v", report, refs)
			}
		})
	}
}

// Review of #170: the collector must not treat a relative state directory
// as "no database" (policy validation also rejects one).
func TestStagehandDatabaseRejectsRelativeStateDir(t *testing.T) {
	opts := &Options{ServiceSources: ServiceSources{StagehandStateDir: "stagehand state"}}
	report := &core.CollectorReport{Status: core.CollectorRan}
	gatherStagehandDatabase(context.Background(), opts, report, nil, "", nil)
	if report.Status == core.CollectorRan || report.Unknowns == 0 {
		t.Fatalf("relative state directory skipped silently: %+v", report)
	}
}

// Review of #170 round 2: stagehand reads prompt_file and the other file
// fields literally, so $, ` and a leading ~ are part of the file name.
func TestStagehandFileFieldsAreLiteral(t *testing.T) {
	report := &core.CollectorReport{Status: core.CollectorRan}
	spec := "stages:\n  - prompt_file: ../data/f$HOME\n  - env_file: ~x/e`y\n  - prompt_file: /abs/p$X.md\n"
	refs := stagehandSpecRefs(spec, "d", nil, "/runs", "/work/source", "spec", nil, noentry.Guard{}, report)
	want := map[string]bool{"/work/data/f$HOME": false, "/work/source/~x/e`y": false, "/abs/p$X.md": false}
	for _, ref := range refs {
		if _, ok := want[ref.Path]; ok {
			want[ref.Path] = true
		}
	}
	for path, seen := range want {
		if !seen {
			t.Errorf("literal file field %q not protected: %+v", path, refs)
		}
	}
}

// Post-merge review of #170: stagehand file fields are resolved literally
// by stagehandSpecRefs and must not also be read as shell text, or a valid
// literal name like f$UNSET falsely marks the whole source partial.
func TestStagehandLiteralFileFieldsDoNotMarkPartial(t *testing.T) {
	report := &core.CollectorReport{Status: core.CollectorRan}
	spec := "stages:\n  - prompt_file: ../data/f$UNSET\n  - env_file: ../data/f`literal`\n"
	refs := stagehandSpecRefs(spec, "d", nil, "/runs", "/work/source", "spec", nil, noentry.Guard{}, report)
	if report.Status != core.CollectorRan || report.Unknowns != 0 {
		t.Fatalf("literal file fields marked the source partial: %+v", report)
	}
	if len(refs) != 2 {
		t.Fatalf("want both literal targets protected: %+v", refs)
	}
}

// Post-merge review of #170: a stagehand database is a service source on its
// own; it must not be skipped when no other service location is configured.
func TestStagehandStateDirAloneActivatesServices(t *testing.T) {
	refs, report := gatherServiceReferences(context.Background(), &Options{Services: true,
		ServiceSources: ServiceSources{StagehandStateDir: t.TempDir()}})
	if report.Status == core.CollectorSkipped {
		t.Fatalf("services skipped with a stagehand state directory configured: %+v %v", report, refs)
	}
}

// A program given inline (python3 -c '...') is one shell word of many lines.
// Backticks around names in its comments do not make that word an unknown
// path, which would block every removal on the host.
func TestSpecPathReferencesInlineProgramText(t *testing.T) {
	command := func(cmd string) ([]Reference, []string) {
		t.Helper()
		refs, unresolved, err := specPathReferences(fmt.Sprintf("stages:\n  - cmd: %q\n", cmd), "s", "d", nil, stagehandFields, noentry.Guard{})
		if err != nil {
			t.Fatal(err)
		}
		return refs, unresolved
	}
	refs, unresolved := command("exec /usr/bin/python3 -c '\"\"\"Stages and/or calls.\n\n`intake` runs once, `collect` twice.\n\"\"\"\nopen(\"/work/inline-data/in.json\")\n' intake")
	if len(unresolved) != 0 {
		t.Fatalf("inline program text is unresolved: %q", unresolved)
	}
	if !slices.ContainsFunc(refs, func(ref Reference) bool { return ref.Path == "/work/inline-data/in.json" }) {
		t.Fatalf("path in the program is not protected: %+v", refs)
	}
	for _, cmd := range []string{
		"python3 -c '\n# `intake` runs once.\nopen(\"/work/inline-data/in.json\")\n'",
		// Live 2026-12-26: names beside paths, and a docstring inside a function.
		"exec /usr/bin/python3 -IB -c '\"\"\"Stages.\n\n  journal/  the directory of `use`, only read\n\"\"\"\ndef f(name):\n    \"\"\"The new file `name`.\"\"\"\nopen(\"/work/inline-data/in.json\")\nexit('\"'\"'no'\"'\"')\n' intake",
		"python3 -c '\nimport os\nos.system(\"rm -rf `pwd`/build /work/inline-data/in.json\")\n'",
		// The path touches a backtick.
		"python3 -c '\nimport os\nos.system(\"tar cf /srv/o.tar -T `ls /work/inline-data/in.json`\")\n'",
		"python3 -c '\n\"\"\"Reads `/work/inline-data/in.json`.\"\"\"\n'",
		"python3 -c '`/work/inline-data/in.json`'",
		// Code after a closing backtick is not part of a path.
		"python3 -c '\n# `root`/name\nitems = [1]\nopen(\"/work/inline-data/in.json\")\n'",
	} {
		refs, unresolved := command(cmd)
		if len(unresolved) != 0 {
			t.Errorf("inline program text is unresolved: %q", unresolved)
		}
		if !slices.ContainsFunc(refs, func(ref Reference) bool { return ref.Path == "/work/inline-data/in.json" }) {
			t.Errorf("path in the program is not protected: %q: %+v", cmd, refs)
		}
	}
	for _, cmd := range []string{
		"rm -rf \"$(\n  git rev-parse --show-toplevel\n)/build\"",
		"rm -rf \"`\n  git rev-parse --show-toplevel\n`/build\"",
		"bash -c '\nset -e\nrm -rf $(pwd)/build\n'",
		"bash -c '\nset -e\nrm -rf `pwd`/build\n'",
		"bash -c '\nrm -rf `pwd`\\\n/build\n'",
		"bash -c '\nD=`pwd`\nrm -rf $D/build\n'",
		"bash -c '\ncd `git rev-parse --show-toplevel`\nrm -rf build/x\n'",
		"cd \"`git\n rev-parse`\"\nbash -c 'cd `git rev-parse --show-toplevel`\nrm -rf build/x'",
		"python3 -c \"\n# `git rev-parse --show-toplevel`\nopen('a/b')\n\"",
		"bash -c \"python3 -c '\n# `pwd`\nopen(1/2)\n'\"",
		"python3 -c '\nopen(\"$OUT/`x`\")\n'",
		"python3 -c '`x`/a' || bash -c '`x`/a'",
		"python3 -mIPython -c '!rm -rf `pwd`/build'",
		"python3 -Im IPython -c '!rm -rf `pwd`/build'",
		"flock /run/lock/python -c '\n# x\ncd `git rev-parse --show-toplevel`\nrm -rf build/x\n'",
		"flock /run/lock/python -c '\"\"\"\n`pwd`\n\"\"\"\nrm -rf build/x\n'",
		"su python -c '\"\"\"\n`pwd`\n\"\"\"\nrm -rf build/x\n'",
		"docker run --entrypoint bash python -c '\"\"\"\n`pwd`\n\"\"\"\nrm -rf build/x\n'",
		"eval python3 -c '\"\"\"\n`pwd`\n\"\"\"\nopen(\"a/b\")\n'",
		"ssh host python3 -c '\"\"\"\n`pwd`\n\"\"\"\nopen(\"a/b\")\n'",
		"python3 -c \"\nfrom pathlib import Path\nopen(Path('$OUT')/'state.json')\n\"",
		"python3 -c \"\nopen('$OUT' +\n  '/state.json')\n\"",
	} {
		if _, unresolved := command(cmd); len(unresolved) == 0 {
			t.Errorf("unknown path was missed in %q", cmd)
		}
	}
}

// #386: splitting a program into words cuts up a path that holds a space or a
// parenthesis, and stops at a depth; the path between backticks still counts.
func TestInlineProgramBacktickPathsThatWordsMiss(t *testing.T) {
	for want, cmd := range map[string]string{
		"/work/report(1)/in.json": "python3 -c '\n\"\"\"Reads `/work/report(1)/in.json`.\"\"\"\n'",
		"/work/my report/in.json": "python3 -c '\n\"\"\"Reads `/work/my report/in.json`.\"\"\"\n'",
		"/work/deep/in.json":      `python3 -c '"a \"b (c \\\"d ` + "`/work/deep/in.json`" + ` e\\\")\""'`,
	} {
		refs, unresolved, err := specPathReferences(fmt.Sprintf("stages:\n  - cmd: %q\n", cmd), "s", "d", nil, stagehandFields, noentry.Guard{})
		if err != nil {
			t.Fatal(err)
		}
		if len(unresolved) != 0 {
			t.Errorf("%s: unresolved: %q", want, unresolved)
		}
		if !slices.ContainsFunc(refs, func(ref Reference) bool { return ref.Path == want }) {
			t.Errorf("%s is not protected: %+v", want, refs)
		}
	}
}

// Usage text between backticks names its program and the paths in its options
// (#390, #397, #399, #400, #402, #403, #404). Any other pattern, and a ~ that
// cannot be expanded, stays unresolved (#393, #395). No wanted path means
// unresolved.
func TestInlineProgramBacktickUsageText(t *testing.T) {
	t.Setenv("HOME", "/opt")
	for span, want := range map[string][]string{
		"/opt/run.sh [--force]":                          {"/opt/run.sh"},
		"/opt/run.sh [-f] [--dry-run]":                   {"/opt/run.sh"},
		"/opt/run.sh [-1] FILE":                          {"/opt/run.sh"},
		"/opt/run.sh [--force] FILE":                     {"/opt/run.sh"},
		"/opt/run.sh [--force] /x/y":                     {"/opt/run.sh", "/x/y"},
		"/opt/run.sh [--force] ~/x/y":                    {"/opt/run.sh", "/opt/x/y"},
		"/opt/run.sh [--force] --out=/x/y":               {"/opt/run.sh", "/x/y"},
		"/opt/run.sh [-a] subcmd [--force]":              {"/opt/run.sh"},
		"/opt/run.sh [-a] /x/y [--b=/z]":                 {"/opt/run.sh", "/x/y", "/z"},
		"/opt/run.sh [-a] /x/my y":                       {"/opt/run.sh", "/x/my y"},
		"/opt/run.sh [-a] /x/my y [--b]":                 {"/opt/run.sh", "/x/my y"},
		"/opt/run.sh [-a] --out=/x/my y":                 {"/opt/run.sh", "/x/my y"},
		"/opt/run.sh [-a] ~/my y":                        {"/opt/run.sh", "/opt/my y"},
		"/opt/run.sh [-a] /x/my y FILE":                  {"/opt/run.sh", "/x/my y"},
		"/opt/run.sh [-a] /x/my y /z/q":                  {"/opt/run.sh", "/x/my y", "/z/q"},
		"/opt/run.sh [-a] /x/my y --out=/z/q":            {"/opt/run.sh", "/x/my y", "/z/q"},
		"/opt/run.sh [-a] /x/Run [-b] y":                 {"/opt/run.sh", "/x/Run", "/x/Run [-b]"},
		"/opt/run.sh [-a] --out=/x/Run [-b]":             {"/opt/run.sh", "/x/Run", "/x/Run [-b]"},
		"/opt/run.sh /x/my y [-a] /z/q":                  {"/opt/run.sh", "/x/my y", "/z/q"},
		"/opt/run.sh /x/my y [-a] --out=/z/q":            {"/opt/run.sh", "/x/my y", "/z/q"},
		"/opt/run.sh /x/my y [-a] FILE [-b]":             {"/opt/run.sh", "/x/my y"},
		"/opt/run.sh ~/my y [-a] /z/q":                   {"/opt/run.sh", "/opt/my y", "/z/q"},
		"/opt/run.sh /x/Run [-a] /z/q":                   {"/opt/run.sh", "/x/Run", "/x/Run [-a]", "/z/q"},
		"/opt/run.sh [-a] --env=K=/x/Run [-b]":           {"/opt/run.sh", "/x/Run", "/x/Run [-b]"},
		"/opt/run.sh [-a] --out=/a:/x/Run [-b]":          {"/opt/run.sh", "/a", "/x/Run", "/x/Run [-b]"},
		"/opt/run.sh [--out=/x/my dir_1:/z]":             {"/opt/run.sh", "/x/my dir_1", "/z"},
		"/opt/run.sh [-a] --in=file:///x/Run [-b]":       {"/opt/run.sh", "/x/Run", "/x/Run [-b]"},
		"/opt/run.sh [-a] /x/f=g [-b]":                   {"/opt/run.sh", "/x/f=g", "/x/f=g [-b]"},
		"/opt/run.sh [-a]" + strings.Repeat(" word", 60): {"/opt/run.sh"},
		"/opt/run.sh [--in /x/my y --out /z]":            {"/opt/run.sh", "/x/my y", "/z"},
		"/opt/run.sh [--file\u00a0/x/y]":                 {"/opt/run.sh", "/x/y"},
		"/data/Run [-a] x":                               {"/data/Run", "/data/Run [-a]", "/data/Run [-a] x"},
		"/data/Run [-a] FILE [-b]":                       {"/data/Run", "/data/Run [-a]"},
		"/opt/run.sh [--file=/x/y]":                      {"/opt/run.sh", "/x/y"},
		"/opt/run.sh [--file=/x/my y]":                   {"/opt/run.sh", "/x/my y"},
		"/opt/run.sh [--file F]":                         {"/opt/run.sh"},
		"/opt/run.sh [--file /x/y]":                      {"/opt/run.sh", "/x/y"},
		"/opt/run.sh [--file /x/my y]":                   {"/opt/run.sh", "/x/my y"},
		"/opt/run.sh [-c | --config /x/my y]":            {"/opt/run.sh", "/x/my y"},
		"/opt/run.sh [-a --file /x/my y]":                {"/opt/run.sh", "/x/my y"},
		"/opt/run.sh [-c | --config ~/my y]":             {"/opt/run.sh", "/opt/my y"},
		"/opt/run.sh [-c ~ approx]":                      {"/opt/run.sh", "/opt"},
		"/opt/run.sh [-a /x] [--b=/y]":                   {"/opt/run.sh", "/x", "/y"},
		"/opt/run.sh --in=/x/y [--force]":                {"/opt/run.sh", "/x/y"},
		"/opt/my tool [--force]":                         {"/opt/my tool", "/opt/my tool [--force]"},
		"/opt/my tool [--force] FILE":                    {"/opt/my tool", "/opt/my tool [--force] FILE"},
		"/opt/my tool [--force] /x/y":                    {"/opt/my tool", "/x/y", "/opt/my tool [--force] /x/y"},
		"~/run.sh [--force]":                             {"/opt/run.sh"},
		"~/run.sh [--file=~/x]":                          {"/opt/run.sh", "/opt/x"},
		"~/my tool [--force]":                            {"/opt/my tool"},
		"~/my tool [--force] FILE":                       {"/opt/my tool", "/opt/my tool [--force] FILE"},
		"~ approx":                                       {"/opt"},
		"/opt/run.sh {start":                             nil,
		"/opt/run.sh /in/*.json":                         nil,
		"/opt/run.sh /in/*.json [--force]":               nil,
		"/opt/run.sh [--force] /in/*.json":               nil,
		"/opt/run.sh [--force] ~nosuchuser/x":            nil,
		"/opt/run.sh [--force] --out=~nosuchuser/x":      nil,
		"/opt/run.sh [--force] --out=/in/*.json":         nil,
		"/opt/run.sh [--file=/in/*.json]":                nil,
		"/opt/run.sh [-c | --config ~nosuchuser/my y]":   nil,
		"/opt/run.sh --f=~nosuchuser/x":                  nil,
		"/opt/run.sh [--f=~nosuchuser/]":                 nil,
		"/data/Run [1-3]/in.json":                        nil,
		"/data/Run [1-3]":                                nil,
		"/data/Run [-1]/in.json":                         nil,
		"/data/Run [-a] x/in.json":                       nil,
		"/data/my dir*/in.json":                          nil,
		"/data/my dir*":                                  nil,
		"/opt/my dir/*.json":                             nil,
		"/opt/*.json":                                    nil,
		"~/my dir*/run.sh":                               nil,
		"~/*.json [--force]":                             nil,
		"~nosuchuser/x":                                  nil,
		"~nosuchuser/x [--force]":                        nil,
		"~nosuchuser x":                                  nil,
	} {
		cmd := "python3 -c '\n\"\"\"Usage: `" + span + "`.\"\"\"\n'"
		refs, unresolved, err := specPathReferences(fmt.Sprintf("stages:\n  - cmd: %q\n", cmd), "s", "d", nil, stagehandFields, noentry.Guard{})
		if err != nil {
			t.Fatal(err)
		}
		if (len(unresolved) == 0) != (want != nil) {
			t.Errorf("%s: unresolved %q, want paths %q", span, unresolved, want)
		}
		for _, path := range want {
			if !slices.ContainsFunc(refs, func(ref Reference) bool { return ref.Path == path }) {
				t.Errorf("%s: %s is not protected: %+v", span, path, refs)
			}
		}
	}
}

// Wherever a path stands in usage text, and whatever follows it, it is found
// or the line stays unresolved: a silent miss would let it be removed.
func TestInlineProgramUsageTextNeverMissesAPath(t *testing.T) {
	paths := []string{"/x/a", "/x/my b", "/x/c d e", "/x/Run [-q]", "/x/f=g", "/x/f=g [-z]"}
	words := []string{"FILE", "-v", ">", "--n=1", "|", "~", "a=b", "[-z]", "[--k V]"}
	rng := rand.New(rand.NewPCG(406, 1))
	for range 500 {
		span := "/opt/my tool"
		want := []string{"/opt/my tool"}
		if rng.IntN(2) == 0 {
			path := paths[rng.IntN(len(paths))]
			span += []string{" ", " --in="}[rng.IntN(2)] + path
			want = append(want, path)
		}
		span += " [-a]"
		for range 1 + rng.IntN(6) {
			path := paths[rng.IntN(len(paths))]
			switch form := rng.IntN(9); {
			case form == 0:
				span += " " + path
			case form == 1:
				span += " --out=" + path
			case form == 2 && !strings.Contains(path, "["):
				span += " [--in " + path + " -v]"
			case form == 3 && !strings.Contains(path, "["):
				span += " [-i | --in=" + path + "]"
			case form == 6:
				span += " --env=K=" + path
			case form == 7:
				span += " --out=/a:" + path
			case form == 8:
				span += " --in=file://" + path
			default:
				span += " " + words[rng.IntN(len(words))]
				continue
			}
			want = append(want, path)
		}
		cmd := "python3 -c '\n\"\"\"Usage: `" + span + "`.\"\"\"\n'"
		refs, unresolved, err := specPathReferences(fmt.Sprintf("stages:\n  - cmd: %q\n", cmd), "s", "d", nil, stagehandFields, noentry.Guard{})
		if err != nil {
			t.Fatal(err)
		}
		if len(unresolved) != 0 {
			continue
		}
		for _, path := range want {
			if !slices.ContainsFunc(refs, func(ref Reference) bool { return ref.Path == path }) {
				t.Errorf("%s: %s is neither protected nor reported", span, path)
			}
		}
	}
}

// Whatever a program holds, inlineProgram reads it from a single-quoted
// argument as the same word the shell passes on, and never from another
// quoting.
func TestInlineProgramMatchesShellWords(t *testing.T) {
	pieces := []string{"`x`", "'", "\"", "\\", "\n", " ", "/", "$A", "#", "print(1)", ";", "é"}
	rng := rand.New(rand.NewPCG(747223, 1))
	for range 300 {
		var program strings.Builder
		for range 1 + rng.IntN(12) {
			program.WriteString(pieces[rng.IntN(len(pieces))])
		}
		text := program.String()
		quote := `'"'"'`
		if rng.IntN(2) == 0 {
			quote = `'\''`
		}
		command := "exec /usr/bin/python3 -IB -c '" + strings.ReplaceAll(text, "'", quote) + "' run"
		if got, ok := inlineProgram(command); got != text || ok == strings.Contains(text, "$") {
			t.Fatalf("program in %q read as %q, %v", command, got, ok)
		}
		if !slices.Contains(shellWords(command), text) {
			t.Fatalf("the shell passes %q, not %q", shellWords(command), text)
		}
	}
	for _, command := range []string{"python3 -c \"`x`\"", "python3 -c '`x`'\"`y`\"", "python3 -c '`x`", "bash -c '`x`'", "python3 run.py '`x`'"} {
		if got, ok := inlineProgram(command); ok {
			t.Errorf("inlineProgram(%q) = %q", command, got)
		}
	}
}
