package scan

import (
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTOMLLock(t *testing.T) {
	dir := t.TempDir()
	p := write(t, dir, "poetry.lock", `[[package]]
name = "pydantic_ai_slim"
version = "2.70.1"

[package.dependencies]
version = "9.9.9"

[[package]]
name = "requests"
version = "2.32.0"
`)
	pins, err := TOMLLock(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(pins) != 1 || pins[0].Package != "pydantic-ai-slim" || pins[0].Version != "2.70.1" {
		t.Fatalf("pins = %+v", pins)
	}
}

func TestRequirements(t *testing.T) {
	dir := t.TempDir()
	p := write(t, dir, "requirements.txt", "pydantic-ai[mcp] == 2.58.0  # pinned\npydantic-ai-harness>=0.80\nPydantic_AI_Harness===0.70.0\n")
	pins, err := Requirements(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(pins) != 2 || pins[0].Version != "2.58.0" || pins[1].Package != "pydantic-ai-harness" {
		t.Fatalf("pins = %+v", pins)
	}
}

func keys(hs []Hint) map[string]int {
	m := map[string]int{}
	for _, h := range hs {
		m[h.Key] = h.Line
	}
	return m
}

func TestSource(t *testing.T) {
	dir := t.TempDir()
	p := write(t, dir, "a.py", `from x import AGUIAdapter
class T(WrapperToolset): pass
m = MCP(url="https://h.invalid/k")
n = MCP(
    url="https://h.invalid/k2",
    id="ok",
)
browser = CDPBrowser()
agent = Agent("google-vertex:model")
`)
	hs, err := Source(p)
	if err != nil {
		t.Fatal(err)
	}
	k := keys(hs)
	want := map[string]int{"mcp-apps-hook": 2, "mcp-url-no-id": 3, "browser": 8, "client-history-google": 1}
	for key, line := range want {
		if k[key] != line {
			t.Errorf("%s: line %d, want %d (all: %v)", key, k[key], line, k)
		}
	}
	if _, ok := k["codemode-deferred"]; ok {
		t.Errorf("unexpected codemode hint")
	}
}

func TestSourceNoAdapterNoHookHint(t *testing.T) {
	dir := t.TempDir()
	p := write(t, dir, "b.py", "hooks.on.before_tool_execute()\nx = MyMCP(url='u')\nm = MCP(url='u', id='x')\n")
	hs, err := Source(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(hs) != 0 {
		t.Fatalf("hints = %+v", hs)
	}
}

func TestPathsSkipsVenv(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, ".venv/lib/requirements.txt", "pydantic-ai==2.60.0\n")
	write(t, dir, "uv.lock", "[[package]]\nname = \"pydantic-ai\"\nversion = \"2.81.0\"\n")
	res, err := Paths([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Pins) != 1 || res.Pins[0].Version != "2.81.0" {
		t.Fatalf("pins = %+v", res.Pins)
	}
}
