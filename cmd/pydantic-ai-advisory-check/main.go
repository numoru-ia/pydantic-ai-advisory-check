// Command pydantic-ai-advisory-check reads a Python project's lockfiles and
// sources and reports which Pydantic AI advisories of 2026-11-04 and
// 2026-12-09 affect the pinned versions, and where the code uses the patterns
// each advisory names. It reads files only and makes no network call.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/numoru-ia/pydantic-ai-advisory-check/internal/catalog"
	"github.com/numoru-ia/pydantic-ai-advisory-check/internal/scan"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pydantic-ai-advisory-check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	ci := fs.Bool("ci", false, "exit 2 when a pinned version is affected by an advisory")
	showCatalog := fs.Bool("catalog", false, "print the advisory catalog and exit")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: pydantic-ai-advisory-check [-ci] [-catalog] PATH...")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if *showCatalog {
		printCatalog(stdout)
		return 0
	}
	paths := fs.Args()
	if len(paths) == 0 {
		paths = []string{"."}
	}
	res, err := scan.Paths(paths)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	affected := report(stdout, res)
	if *ci && affected > 0 {
		return 2
	}
	return 0
}

func printCatalog(w io.Writer) {
	fmt.Fprintf(w, "Pydantic AI advisories (snapshot %s)\n", catalog.Snapshot)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "GHSA\tCVE\tSEVERITY\tRANGES")
	for _, a := range catalog.Advisories {
		var rs []string
		for _, r := range a.Ranges {
			lo := r.Min
			if lo == "" {
				lo = "*"
			}
			hi := "<=" + r.Max
			if r.Before != "" {
				hi = "<" + r.Before
			}
			rs = append(rs, fmt.Sprintf("%s %s..%s (fixed %s)", r.Package, lo, hi, r.Fixed))
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", a.GHSA, a.CVE, a.Severity, strings.Join(rs, "; "))
	}
	tw.Flush()
}

// report prints pins and hints and returns how many pins are affected.
func report(w io.Writer, res scan.Result) int {
	affectedBy := map[string]bool{} // GHSA -> some pin is affected
	affected := 0
	if len(res.Pins) == 0 {
		fmt.Fprintln(w, "no pinned pydantic-ai, pydantic-ai-slim or pydantic-ai-harness found in uv.lock, poetry.lock, pdm.lock, pylock*.toml or *requirements*.txt")
	} else {
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "FILE\tPACKAGE\tVERSION\tSTATUS\tADVISORIES")
		for _, p := range res.Pins {
			ms := catalog.Affecting(p.Package, p.Version)
			status, ids := "ok", "-"
			if len(ms) > 0 {
				affected++
				status = "vulnerable"
				var list []string
				for _, m := range ms {
					affectedBy[m.Advisory.GHSA] = true
					list = append(list, fmt.Sprintf("%s(fixed %s)", m.Advisory.GHSA, m.Fixed))
				}
				ids = strings.Join(list, " ")
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", p.File, p.Package, p.Version, status, ids)
		}
		tw.Flush()
	}

	if len(res.Hints) > 0 {
		byKey := map[string][]catalog.Advisory{}
		for _, a := range catalog.Advisories {
			byKey[a.Hint] = append(byKey[a.Hint], a)
		}
		hints := append([]scan.Hint(nil), res.Hints...)
		sort.SliceStable(hints, func(i, j int) bool {
			if hints[i].File != hints[j].File {
				return hints[i].File < hints[j].File
			}
			return hints[i].Line < hints[j].Line
		})
		fmt.Fprintln(w)
		fmt.Fprintln(w, "code that matches an advisory's conditions (review, not a verdict):")
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "WHERE\tPATTERN\tADVISORY\tPINNED VERSION")
		for _, h := range hints {
			for _, a := range byKey[h.Key] {
				state := "patched or not pinned"
				if affectedBy[a.GHSA] {
					state = "affected"
				}
				fmt.Fprintf(tw, "%s:%d\t%s\t%s\t%s\n", h.File, h.Line, h.Key, a.GHSA, state)
			}
		}
		tw.Flush()
	}
	fmt.Fprintf(w, "\n%d pinned version(s) affected; catalog snapshot %s, check %s for newer advisories\n",
		affected, catalog.Snapshot, "https://github.com/pydantic/pydantic-ai/security/advisories")
	return affected
}
