package frontend

import (
	"os"
	"path/filepath"
	"testing"
)

func TestERDDiscoveryHonorsExcludedSourceRoot(t *testing.T) {
	root := t.TempDir()
	erb := filepath.Join(root, "ERB")
	if err := os.Mkdir(erb, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(erb, "TABLE.ERD"), []byte("0,VALUE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	included := loadERDNameTablesWithReader(root, true, nil, nil, newCSVSourceReader("emuera-em"))
	if len(included.Tables) != 1 {
		t.Fatalf("included tables=%#v", included.Tables)
	}
	for _, pattern := range []string{"ERB", "ERB/**", "E?B/**"} {
		excluded := loadERDNameTablesWithReader(root, true, []string{pattern}, nil, newCSVSourceReader("emuera-em"))
		if len(excluded.Tables) != 0 {
			t.Fatalf("excluded with %q: %#v", pattern, excluded.Tables)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("Use ERD:YES\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(erb, 0); err != nil {
		t.Skipf("cannot restrict directory: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(erb, 0o700) })
	if _, err := os.ReadDir(erb); err == nil {
		t.Skip("directory permissions do not restrict this user")
	}
	result, err := Analyze(Request{Root: root, Engine: "emuera-em", Excludes: []string{"ERB/**"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, issue := range result.Candidates {
		if issue.Code == "ERA000" {
			t.Fatalf("excluded root produced read error: %#v", result.Candidates)
		}
	}
}

func TestERDStatFailureRetainsUnknownSource(t *testing.T) {
	root := t.TempDir()
	erb := filepath.Join(root, "ERB")
	if err := os.Mkdir(erb, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(erb, "TABLE@2.ERD")
	if err := os.Symlink("missing.erd", path); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	sourcePath := filepath.Join(erb, "missing.ERB")
	if err := os.Symlink("missing.erb", sourcePath); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	result, err := Analyze(Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	facts := result.Project.LoaderFacts()
	if !facts.UserTableSourcesUnknown || len(facts.UserTableSources) != 1 {
		t.Fatalf("lost unavailable table source: %+v", facts.UserTableSources)
	}
	source := facts.UserTableSources[0]
	if source.PrimaryPath != path || !source.PrimaryUnknown || source.Key.Variable != "TABLE" || source.Key.Dimension != 2 || !source.Key.Explicit {
		t.Fatalf("incorrect unavailable table source: %+v", source)
	}
	counts := make(map[string]int)
	for _, issue := range result.Candidates {
		if issue.Code == "ERA000" {
			counts[issue.At.File]++
		}
	}
	if counts[path] != 1 || counts[sourcePath] != 1 {
		t.Fatalf("missing or duplicate read errors: %+v", result.Candidates)
	}
}
