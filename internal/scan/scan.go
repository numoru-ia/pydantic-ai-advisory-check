// Package scan reads Python lockfiles and requirement files for pinned
// Pydantic AI versions, and Python sources for the code patterns that make
// each advisory relevant. It only reads files: it imports nothing, runs
// nothing and makes no network call.
package scan

import (
	"bufio"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/numoru-ia/pydantic-ai-advisory-check/internal/catalog"
)

// Pin is a package version found in a lockfile or requirements file.
type Pin struct {
	File    string
	Package string
	Version string
}

// Hint is a source file that uses a pattern named by an advisory.
type Hint struct {
	File string
	Line int
	Key  string
	Text string
}

// Result is everything found under the scanned paths.
type Result struct {
	Pins  []Pin
	Hints []Hint
}

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, ".venv": true, "venv": true,
	"__pycache__": true, ".mypy_cache": true, ".tox": true, "site-packages": true,
}

// Paths scans each path (a file or a directory, walked recursively).
func Paths(paths []string) (Result, error) {
	var res Result
	for _, root := range paths {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if p != root && skipDirs[d.Name()] {
					return filepath.SkipDir
				}
				return nil
			}
			return res.file(p)
		})
		if err != nil {
			return res, err
		}
	}
	sort.SliceStable(res.Pins, func(i, j int) bool {
		if res.Pins[i].File != res.Pins[j].File {
			return res.Pins[i].File < res.Pins[j].File
		}
		return res.Pins[i].Package < res.Pins[j].Package
	})
	return res, nil
}

func (r *Result) file(p string) error {
	base := filepath.Base(p)
	switch {
	case base == "uv.lock" || base == "poetry.lock" || base == "pdm.lock" ||
		base == "pylock.toml" || (strings.HasPrefix(base, "pylock.") && strings.HasSuffix(base, ".toml")):
		pins, err := TOMLLock(p)
		r.Pins = append(r.Pins, pins...)
		return err
	case strings.HasSuffix(base, ".txt") && strings.Contains(base, "requirements"):
		pins, err := Requirements(p)
		r.Pins = append(r.Pins, pins...)
		return err
	case strings.HasSuffix(base, ".py"):
		hints, err := Source(p)
		r.Hints = append(r.Hints, hints...)
		return err
	}
	return nil
}

var (
	tomlName    = regexp.MustCompile(`^name\s*=\s*"([^"]+)"`)
	tomlVersion = regexp.MustCompile(`^version\s*=\s*"([^"]+)"`)
)

// TOMLLock reads [[package]] / [[packages]] tables (uv, poetry, pdm, PEP 751)
// and keeps the packages the catalog covers.
func TOMLLock(p string) ([]Pin, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	known := catalog.Packages()
	var out []Pin
	var name string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "[") {
			name = ""
			continue
		}
		if m := tomlName.FindStringSubmatch(line); m != nil {
			name = catalog.Normalize(m[1])
			continue
		}
		if m := tomlVersion.FindStringSubmatch(line); m != nil && name != "" {
			if known[name] {
				out = append(out, Pin{File: p, Package: name, Version: m[1]})
			}
			name = ""
		}
	}
	return out, sc.Err()
}

var reqPin = regexp.MustCompile(`^([A-Za-z0-9_.\-]+)(\[[^\]]*\])?\s*===?\s*([A-Za-z0-9_.+!\-]+)`)

// Requirements reads "name==version" lines from a requirements file.
func Requirements(p string) ([]Pin, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	known := catalog.Packages()
	var out []Pin
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if i := strings.Index(line, "#"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		m := reqPin.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		if name := catalog.Normalize(m[1]); known[name] {
			out = append(out, Pin{File: p, Package: name, Version: m[3]})
		}
	}
	return out, sc.Err()
}

var (
	reUIAdapter = regexp.MustCompile(`\b(VercelAIAdapter|AGUIAdapter)\b`)
	reHook      = regexp.MustCompile(`\b(before_tool_execute|wrap_tool_execute|WrapperToolset)\b`)
	reURLArg    = regexp.MustCompile(`(^|[(,\s])url\s*=`)
	reHasID     = regexp.MustCompile(`\bid\s*=`)
	reSanitize  = regexp.MustCompile(`\bsanitize_messages\b`)
	reGoogle    = regexp.MustCompile(`\b(GoogleModel|GoogleInteractionsModel)\b|["'](google-gla|google-vertex):`)
	reCodeMode  = regexp.MustCompile(`\b(CodeMode|HandleDeferredToolCalls|forward_deferred_calls\s*=\s*True|delegated_results)\b`)
	reBrowser   = regexp.MustCompile(`\b(PlaywrightBrowser|CDPBrowser)\b`)
)

// Source reports, per file, the first line of each pattern an advisory names.
// A hint says "this advisory's conditions may apply here", never "vulnerable".
func Source(p string) ([]Hint, error) {
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(string(data), "\n")
	first := func(re *regexp.Regexp) (int, string) {
		for i, l := range lines {
			if re.MatchString(l) {
				return i + 1, strings.TrimSpace(l)
			}
		}
		return 0, ""
	}
	var out []Hint
	add := func(key string, n int, text string) {
		if n > 0 {
			out = append(out, Hint{File: p, Line: n, Key: key, Text: text})
		}
	}
	uiLine, _ := first(reUIAdapter)
	if uiLine > 0 {
		if n, t := first(reHook); n > 0 {
			add(catalog.HintMCPAppsHook, n, t)
		}
		if n, _ := first(reGoogle); n > 0 {
			add(catalog.HintClientHistory, uiLine, strings.TrimSpace(lines[uiLine-1]))
		}
	} else if n, t := first(reSanitize); n > 0 {
		if g, _ := first(reGoogle); g > 0 {
			add(catalog.HintClientHistory, n, t)
		}
	}
	// MCP(...) calls with url= and no explicit id=. The call is read up to its
	// closing parenthesis or 8 lines, whichever comes first.
	for i, l := range lines {
		k := strings.Index(l, "MCP(")
		if k < 0 || (k > 0 && isIdent(l[k-1])) {
			continue
		}
		call := l[k+len("MCP("):]
		for j := i + 1; j < len(lines) && j < i+8 && strings.Count(call, "(")+1 > strings.Count(call, ")"); j++ {
			call += "\n" + lines[j]
		}
		if reURLArg.MatchString(call) && !reHasID.MatchString(call) {
			add(catalog.HintMCPURLNoID, i+1, strings.TrimSpace(l))
			break
		}
	}
	if n, t := first(reCodeMode); n > 0 {
		add(catalog.HintCodeMode, n, t)
	}
	if n, t := first(reBrowser); n > 0 {
		add(catalog.HintBrowser, n, t)
	}
	return out, nil
}

func isIdent(c byte) bool {
	return c == '_' || c == '.' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}
