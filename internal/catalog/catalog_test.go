package catalog

import "testing"

func TestCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"2.80.0", "2.79.0", 1},
		{"2.79.0", "2.79.0", 0},
		{"2.79", "2.79.0", 0},
		{"2.0.0b6", "2.0.0", -1},
		{"2.0.0b5", "2.0.0b6", -1},
		{"2.0.0rc1", "2.0.0b6", 1},
		{"2.0.0a9", "2.0.0b1", -1},
		{"1.107.12", "1.107.11", 1},
		{"v0.80.0", "0.80.0", 0},
		{"2.80.0+local", "2.80.0", 0},
	}
	for _, c := range cases {
		if got := Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func ids(ms []Match) map[string]bool {
	m := map[string]bool{}
	for _, x := range ms {
		m[x.Advisory.GHSA] = true
	}
	return m
}

func TestAffecting(t *testing.T) {
	cases := []struct {
		pkg, ver string
		want     []string
		not      []string
	}{
		{"pydantic-ai-slim", "2.79.0", []string{"GHSA-h696-j8vf-685g", "GHSA-hhg5-78fg-8wp7", "GHSA-985j-fggj-xw7r"}, []string{"GHSA-mgmv-r532-pg36", "GHSA-7rc6-jpf2-2wcw"}},
		{"pydantic-ai", "2.59.0", []string{"GHSA-mgmv-r532-pg36", "GHSA-h696-j8vf-685g", "GHSA-hhg5-78fg-8wp7"}, []string{"GHSA-985j-fggj-xw7r"}},
		{"pydantic-ai", "2.60.0", []string{"GHSA-h696-j8vf-685g"}, []string{"GHSA-mgmv-r532-pg36"}},
		{"pydantic-ai-slim", "2.56.0", []string{"GHSA-hhg5-78fg-8wp7"}, []string{"GHSA-h696-j8vf-685g", "GHSA-mgmv-r532-pg36"}},
		{"pydantic-ai-slim", "2.0.0b5", nil, []string{"GHSA-hhg5-78fg-8wp7"}},
		{"pydantic-ai-slim", "2.0.0b6", []string{"GHSA-hhg5-78fg-8wp7"}, nil},
		{"pydantic-ai-slim", "1.107.11", []string{"GHSA-hhg5-78fg-8wp7"}, nil},
		{"pydantic-ai-slim", "1.107.12", nil, []string{"GHSA-hhg5-78fg-8wp7"}},
		{"pydantic-ai-slim", "1.105.0", nil, []string{"GHSA-hhg5-78fg-8wp7"}},
		{"pydantic-ai-slim", "2.80.0", nil, []string{"GHSA-h696-j8vf-685g", "GHSA-hhg5-78fg-8wp7", "GHSA-985j-fggj-xw7r"}},
		{"pydantic-ai-harness", "0.10.0", []string{"GHSA-985j-fggj-xw7r"}, []string{"GHSA-7rc6-jpf2-2wcw", "GHSA-hhg5-78fg-8wp7"}},
		{"pydantic-ai-harness", "0.79.0", []string{"GHSA-985j-fggj-xw7r", "GHSA-7rc6-jpf2-2wcw", "GHSA-hhg5-78fg-8wp7"}, nil},
		{"pydantic-ai-harness", "0.80.0", nil, []string{"GHSA-985j-fggj-xw7r", "GHSA-7rc6-jpf2-2wcw", "GHSA-hhg5-78fg-8wp7"}},
		{"pydantic", "2.79.0", nil, []string{"GHSA-h696-j8vf-685g"}},
	}
	for _, c := range cases {
		got := ids(Affecting(c.pkg, c.ver))
		for _, w := range c.want {
			if !got[w] {
				t.Errorf("%s %s: want %s, got %v", c.pkg, c.ver, w, got)
			}
		}
		for _, n := range c.not {
			if got[n] {
				t.Errorf("%s %s: did not want %s", c.pkg, c.ver, n)
			}
		}
	}
}

func TestNormalize(t *testing.T) {
	if got := Normalize("Pydantic_AI.Slim"); got != "pydantic-ai-slim" {
		t.Fatalf("got %q", got)
	}
}
