package integration

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic"
)

func TestUserTableDiagnosticsFollowAdmission(t *testing.T) {
	for _, test := range []struct {
		name, declaration, table, content, code string
		want                                    bool
	}{
		{"bound continuation", "#DIM TABLE,3\n", "TABLE.erd", "0,NAME\n{\n", "ERA159", true},
		{"unbound continuation", "#DIM OTHER,3\n", "TABLE.erd", "0,NAME\n{\n", "ERA159", false},
		{"rank mismatch", "#DIM TABLE,3,3\n", "TABLE.erd", "0,NAME\n{\n", "ERA159", false},
		{"erd companion", "#DIM TABLE,3\n", "TABLE.als", "bad,NAME\n", "ERA160", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			files := map[string]string{"ERB/globals.erh": test.declaration, "ERB/main.erb": "@MAIN\nRETURN\n", "ERB/TABLE.erd": "0,NAME\n", "ERB/" + test.table: test.content}
			for name, data := range files {
				path := filepath.Join(root, name)
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
			}
			loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em"})
			if err != nil {
				t.Fatal(err)
			}
			result := semantic.Analyze(loaded.Project, model.Config{Engine: "emuera-em"})
			found := false
			for _, c := range append(loaded.Candidates, result.Candidates...) {
				if c.Code == test.code && filepath.Base(c.At.File) == test.table {
					found = true
				}
			}
			if found != test.want {
				t.Fatalf("diagnostic %s = %v, want %v; frontend=%#v semantic=%#v", test.code, found, test.want, loaded.Candidates, result.Candidates)
			}
		})
	}
}

func TestUserTableAliasSharedStateAndExclusion(t *testing.T) {
	for _, test := range []struct {
		name                         string
		exclude                      []string
		primary                      string
		firstAlias                   string
		wantDuplicate, wantMalformed bool
	}{
		{"shared alias aborts later row", nil, "0,NAME\n", "0,SHARED\n", true, false},
		{"distinct alias reaches later row", nil, "0,NAME\n", "0,OTHER\n", false, true},
		{"excluded companion", []string{"ERB/USER_B.als"}, "0,NAME\n", "0,OTHER\n", false, false},
		{"excluded primary", []string{"ERB/USER_B.erd"}, "0,NAME\n", "0,OTHER\n", false, false},
		{"aborted primary", nil, "0,NAME\n{\n", "0,OTHER\n", false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			files := map[string]string{"ERB/globals.erh": "#DIM USER_A,2\n#DIM USER_B,2\n", "ERB/main.erb": "@MAIN\nRETURN\n", "ERB/USER_A.erd": "0,NAME\n", "ERB/USER_A.als": test.firstAlias, "ERB/USER_B.erd": test.primary, "ERB/USER_B.als": "1,SHARED\nbad,NAME\n"}
			for name, data := range files {
				path := filepath.Join(root, name)
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
			}
			loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em", Excludes: test.exclude})
			if err != nil {
				t.Fatal(err)
			}
			result := semantic.Analyze(loaded.Project, model.Config{Engine: "emuera-em"})
			duplicate, malformed := false, false
			for _, c := range result.Candidates {
				if filepath.Base(c.At.File) == "USER_B.als" && c.Code == "ERA160" {
					if c.At.Line == 1 {
						duplicate = true
					}
					if c.At.Line == 2 {
						malformed = true
					}
				}
			}
			if duplicate != test.wantDuplicate || malformed != test.wantMalformed {
				t.Fatalf("duplicate=%v malformed=%v; candidates=%#v", duplicate, malformed, result.Candidates)
			}
		})
	}
}

func TestUserTableAliasUnknownOrderKeepsIndependentIssues(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{"emuera.config": "Sort filenames:NO\n", "ERB/a.erh": "#DIM USER_A,2\n", "ERB/b.erh": "#DIM USER_B,2\n", "ERB/main.erb": "@MAIN\nRETURN\n", "ERB/USER_A.erd": "0,NAME\n", "ERB/USER_B.erd": "0,NAME\n", "ERB/USER_A.als": "0,SHARED\n", "ERB/USER_B.als": "bad,NAME\n1,SHARED\nbad,AFTER\n"}
	for name, data := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	result := semantic.Analyze(loaded.Project, model.Config{Engine: "emuera-em"})
	lines := map[int]bool{}
	for _, c := range result.Candidates {
		if filepath.Base(c.At.File) == "USER_B.als" && c.Code == "ERA160" {
			lines[c.At.Line] = true
		}
	}
	if !lines[1] || lines[2] || lines[3] {
		t.Fatalf("alias diagnostics = %v; candidates=%#v", lines, result.Candidates)
	}
}

func TestUserTableERDCompanionPrecedesCSVCompanion(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{"ERB/globals.erh": "#DIM USER_A,3\n", "ERB/main.erb": "@MAIN\nRETURN\n", "ERB/USER_A.erd": "0,ONE\n", "ERB/USER_A.als": "0,SHARED\n", "CSV/USER_A.csv": "1,TWO\n", "CSV/USER_A.als": "1,SHARED\nbad,NAME\n"}
	for name, data := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	result := semantic.Analyze(loaded.Project, model.Config{Engine: "emuera-em"})
	lines := map[int]bool{}
	for _, c := range result.Candidates {
		if filepath.Base(c.At.File) == "USER_A.als" && filepath.Base(filepath.Dir(c.At.File)) == "CSV" && c.Code == "ERA160" {
			lines[c.At.Line] = true
		}
	}
	if !lines[1] || lines[2] {
		t.Fatalf("alias diagnostics = %v; candidates=%#v", lines, result.Candidates)
	}
}
