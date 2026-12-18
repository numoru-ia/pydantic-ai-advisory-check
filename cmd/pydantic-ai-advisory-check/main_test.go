package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunCI(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("pydantic-ai-slim==2.79.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := run([]string{"-ci", dir}, &out, &errb); code != 2 {
		t.Fatalf("exit %d, out %s err %s", code, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "GHSA-h696-j8vf-685g") {
		t.Fatalf("missing advisory in output: %s", out.String())
	}
	out.Reset()
	if code := run([]string{dir}, &out, &errb); code != 0 {
		t.Fatalf("without -ci exit %d", code)
	}
}

func TestRunPatched(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("pydantic-ai-slim==2.82.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := run([]string{"-ci", dir}, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	if !strings.Contains(out.String(), "0 pinned version(s) affected") {
		t.Fatalf("out: %s", out.String())
	}
}

func TestRunCatalogAndBadPath(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"-catalog"}, &out, &errb); code != 0 || !strings.Contains(out.String(), "GHSA-7rc6-jpf2-2wcw") {
		t.Fatalf("catalog: %d %s", code, out.String())
	}
	if code := run([]string{"/nonexistent/path/for/test"}, &out, &errb); code != 1 {
		t.Fatalf("bad path exit %d", code)
	}
}
