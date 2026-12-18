// Package catalog holds the affected version ranges of the Pydantic AI
// security advisories published on 2026-11-04 and 2026-12-09, copied from the
// advisories themselves (github.com/pydantic/pydantic-ai/security/advisories).
// It is a snapshot: check the advisories page for anything newer.
package catalog

import (
	"strconv"
	"strings"
)

// Snapshot is the date the table below was last checked against the sources.
const Snapshot = "2026-12-17"

// Range is a version range: Min and Max are inclusive, Before is exclusive. An
// empty Min means "from the first release".
type Range struct {
	Package string
	Min     string
	Max     string
	Before  string
	Fixed   string
}

// Advisory is one published advisory and the ranges it affects.
type Advisory struct {
	GHSA     string
	CVE      string
	Severity string
	Title    string
	// Hint names the code pattern that makes the advisory relevant; the scanner
	// uses the same key to report matching source files.
	Hint   string
	Ranges []Range
}

// URL is the advisory page on GitHub.
func (a Advisory) URL() string {
	return "https://github.com/pydantic/pydantic-ai/security/advisories/" + a.GHSA
}

// Hint keys shared with the scanner.
const (
	HintMCPAppsHook   = "mcp-apps-hook"
	HintMCPURLNoID    = "mcp-url-no-id"
	HintClientHistory = "client-history-google"
	HintCodeMode      = "codemode-deferred"
	HintBrowser       = "browser"
)

func both(min, max, fixed string) []Range {
	return []Range{
		{Package: "pydantic-ai", Min: min, Max: max, Fixed: fixed},
		{Package: "pydantic-ai-slim", Min: min, Max: max, Fixed: fixed},
	}
}

// Advisories is the catalog.
var Advisories = []Advisory{
	{
		GHSA: "GHSA-h696-j8vf-685g", CVE: "CVE-2026-148142", Severity: "medium",
		Title: "MCP Apps tool_input sends values added by hooks or WrapperToolset to chat frontends",
		Hint:  HintMCPAppsHook,
		// Advisory: >= 2.57.0, <= 2.79.0, fixed in 2.80.0.
		Ranges: both("2.57.0", "2.79.0", "2.80.0"),
	},
	{
		GHSA: "GHSA-mgmv-r532-pg36", CVE: "CVE-2026-142788", Severity: "medium",
		Title: "A credential in an MCP server URL path could reach chat frontends through MCP Apps events",
		Hint:  HintMCPURLNoID,
		// Advisory: >= 2.57.0, < 2.60.0, fixed in 2.60.0.
		Ranges: []Range{
			{Package: "pydantic-ai", Min: "2.57.0", Before: "2.60.0", Fixed: "2.60.0"},
			{Package: "pydantic-ai-slim", Min: "2.57.0", Before: "2.60.0", Fixed: "2.60.0"},
		},
	},
	{
		GHSA: "GHSA-hhg5-78fg-8wp7", CVE: "CVE-2026-148247", Severity: "medium",
		Title: "Client-submitted file URLs can make the model provider read files with the application's credentials",
		Hint:  HintClientHistory,
		Ranges: append(append(both("1.106.0", "1.107.11", "1.107.12"), both("2.0.0b6", "2.79.0", "2.80.0")...),
			Range{Package: "pydantic-ai-harness", Min: "0.65.0", Max: "0.79.0", Fixed: "0.80.0"}),
	},
	{
		GHSA: "GHSA-985j-fggj-xw7r", CVE: "CVE-2026-149781", Severity: "medium",
		Title: "CodeMode and deferred tool results rebuild data as a file download or provider file reference",
		Hint:  HintCodeMode,
		Ranges: append(both("2.68.0", "2.79.0", "2.80.0"),
			Range{Package: "pydantic-ai-harness", Max: "0.79.0", Fixed: "0.80.0"}),
	},
	{
		GHSA: "GHSA-7rc6-jpf2-2wcw", CVE: "CVE-2026-148141", Severity: "high",
		Title:  "PlaywrightBrowser and CDPBrowser let a page reach private addresses the egress policy refuses",
		Hint:   HintBrowser,
		Ranges: []Range{{Package: "pydantic-ai-harness", Min: "0.24.0", Max: "0.79.0", Fixed: "0.80.0"}},
	},
}

// Packages is the set of package names the catalog covers.
func Packages() map[string]bool {
	m := map[string]bool{}
	for _, a := range Advisories {
		for _, r := range a.Ranges {
			m[r.Package] = true
		}
	}
	return m
}

// Match is an advisory that affects a given package version.
type Match struct {
	Advisory Advisory
	Fixed    string
}

// Affecting returns the advisories whose ranges include pkg@version.
func Affecting(pkg, version string) []Match {
	var out []Match
	for _, a := range Advisories {
		for _, r := range a.Ranges {
			if r.Package != pkg {
				continue
			}
			if r.Min != "" && Compare(version, r.Min) < 0 {
				continue
			}
			if r.Max != "" && Compare(version, r.Max) > 0 {
				continue
			}
			if r.Before != "" && Compare(version, r.Before) >= 0 {
				continue
			}
			out = append(out, Match{Advisory: a, Fixed: r.Fixed})
			break
		}
	}
	return out
}

// Normalize lowercases a PyPI name and folds "_" and "." into "-" (PEP 503).
func Normalize(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	return strings.NewReplacer("_", "-", ".", "-").Replace(name)
}

type version struct {
	release []int
	// pre is the pre-release rank: 0 = a, 1 = b, 2 = rc, 3 = final.
	pre    int
	preNum int
}

func parse(v string) version {
	v = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(v), "v"))
	if i := strings.IndexAny(v, "+"); i >= 0 {
		v = v[:i]
	}
	out := version{pre: 3}
	// Split the release from a pre-release tag such as "b6", "rc1" or "a2".
	for i, c := range v {
		if c != '.' && (c < '0' || c > '9') {
			tag := strings.TrimLeft(v[i:], ".-_")
			v = v[:i]
			for _, p := range []struct {
				s    string
				rank int
			}{{"rc", 2}, {"c", 2}, {"b", 1}, {"a", 0}} {
				if strings.HasPrefix(tag, p.s) {
					out.pre = p.rank
					out.preNum, _ = strconv.Atoi(strings.TrimLeft(tag[len(p.s):], ".-_"))
					break
				}
			}
			break
		}
	}
	for _, s := range strings.Split(strings.TrimRight(v, "."), ".") {
		n, _ := strconv.Atoi(s)
		out.release = append(out.release, n)
	}
	return out
}

// Compare compares two PEP 440 style versions (release segments plus an
// optional a/b/rc pre-release). Post, dev and local parts are ignored. It
// returns -1, 0 or 1.
func Compare(a, b string) int {
	x, y := parse(a), parse(b)
	for i := 0; i < len(x.release) || i < len(y.release); i++ {
		var p, q int
		if i < len(x.release) {
			p = x.release[i]
		}
		if i < len(y.release) {
			q = y.release[i]
		}
		if p != q {
			return sign(p - q)
		}
	}
	if x.pre != y.pre {
		return sign(x.pre - y.pre)
	}
	return sign(x.preNum - y.preNum)
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}
