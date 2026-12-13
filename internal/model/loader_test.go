package model

import (
	"path/filepath"
	"testing"
)

func TestTemplateIDsContains(t *testing.T) {
	ids := TemplateIDs{1, 4, 9}
	for _, id := range []int64{1, 4, 9} {
		if !ids.Contains(id) {
			t.Fatalf("missing %d", id)
		}
	}
	if ids.Contains(2) {
		t.Fatal("unexpected ID")
	}
}

func TestNormalizeLazyPathMakesRelativeSourcePathsComparable(t *testing.T) {
	got := NormalizeLazyPath("", filepath.Join("project", "ERB", "main.erb"))
	want, err := filepath.Abs(filepath.Join("project", "ERB", "main.erb"))
	if err != nil {
		t.Fatal(err)
	}
	abs := NormalizeLazyPath("", want)
	want = OrdinalIgnoreCaseFold(filepath.Clean(want))
	if got != want || abs != want {
		t.Fatalf("relative lazy path = %q, absolute = %q, want %q", got, abs, want)
	}
}

func TestLazyProviderMustMatchAnOccurrence(t *testing.T) {
	root := NormalizeLazyPath("", t.TempDir())
	a := NormalizeLazyPath(root, "a.erb")
	b := NormalizeLazyPath(root, "b.erb")
	manifest := LazyManifest{
		Providers: map[string]LazyProvider{"F": {Path: NormalizeLazyPath(root, "q.erb")}},
		Roots:     []string{root},
	}
	if _, ok := manifest.Resolve("F", a, b); ok {
		t.Fatal("missing provider resolved to an unrelated occurrence")
	}
	manifest.Providers["F"] = LazyProvider{Path: b}
	if got, ok := manifest.Resolve("F", a, b); !ok || got != b {
		t.Fatalf("provider = %q, %v", got, ok)
	}
}
