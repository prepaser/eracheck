package frontend

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic"
)

func TestCSVNameAliasLoadingFollowsPrimaryCompletion(t *testing.T) {
	for _, test := range []struct {
		name, csv string
		wantAlias bool
	}{
		{"complete", "1,NAME\n", true},
		{"aborted", "1,NAME\n{\n", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := csvFixture(t, map[string]string{"Flag.csv": test.csv, "Flag.als": "2,ALIAS\n"})
			reader := newCSVSourceReader("emuera-em")
			aliases := loadCSVAliasesWithReader(root, nil, nil, reader)
			if aliases["FLAG"]["NAME"] != 1 {
				t.Fatalf("primary aliases = %#v", aliases["FLAG"])
			}
			_, found := aliases["FLAG"]["ALIAS"]
			if found != test.wantAlias {
				t.Fatalf("ALS loaded = %v, want %v: %#v", found, test.wantAlias, aliases["FLAG"])
			}
		})
	}
}

func TestAliasDuplicateStopsBeforeMalformedContinuation(t *testing.T) {
	root := csvFixture(t, map[string]string{"Flag.csv": "0,NAME\n", "Flag.als": "1,ALIAS\n2,ALIAS\n{\n"})
	reader := newCSVSourceReader("emuera-em")
	var issues []string
	add := func(_ string, _ int, code, _ string) { issues = append(issues, code) }
	aliases := loadCSVAliasesWithReader(root, nil, add, reader)
	reader.reportPendingReadErrors(add)
	if aliases["FLAG"]["ALIAS"] != 1 || len(issues) != 1 || issues[0] != "ERA160" {
		t.Fatalf("aliases=%#v diagnostics=%v", aliases["FLAG"], issues)
	}
}

func TestDisabledCSVNameTableStopsAtFirstInteger(t *testing.T) {
	root := csvFixture(t, map[string]string{"Flag.csv": "bad,BEFORE\n0,STOP\nbad,AFTER\n{\n", "Flag.als": "bad,ALIAS\n"})
	reader := newCSVSourceReader("emuera-em")
	reader.ambiguousVariableSizes["ABLNAME"] = true
	var got []string
	add := func(_ string, _ int, code, _ string) { got = append(got, code) }
	loadCSVAliasesWithReader(root, map[string][]int{"FLAG": {0}}, add, reader)
	reader.reportPendingReadErrors(add)
	want := []string{"ERA160", "ERA158", "ERA160"}
	if len(got) != len(want) {
		t.Fatalf("diagnostics = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("diagnostics = %v, want %v", got, want)
		}
	}
	got = nil
	LoadCSVNameTables(root, map[string][]int{"FLAG": {0}}, add, "emuera-em")
	if len(got) != 2 || got[0] != "ERA160" || got[1] != "ERA158" {
		t.Fatalf("direct table diagnostics = %v", got)
	}
}

func TestRenameBoundsOnlyCheckAdmittedRows(t *testing.T) {
	for _, test := range []struct {
		engine, row string
		want        int
	}{
		{"emuera-em", "FLAG:100", 0},
		{"emuera-1824", "FLAG:100", 0},
		{"emuera-em", "FLAG:100,ALIAS,EXTRA", 0},
		{"emuera-1824", "FLAG:100,ALIAS,EXTRA", 1},
		{"common", "FLAG:100,ALIAS,EXTRA", 0},
		{"emuera-em", "FLAG:100,ALIAS", 1},
		{"emuera-em", "FLAG:100;comment,ALIAS", 1},
		{"emuera-em", "FLAG:99,ALIAS", 0},
	} {
		t.Run(test.engine+"/"+test.row, func(t *testing.T) {
			root := csvFixture(t, map[string]string{"_Rename.csv": test.row + "\n"})
			count := 0
			checkRenameCSVWithReader(root, map[string][]int{"FLAG": {100}}, func(_ string, _ int, code, _ string) {
				if code == "ERA142" {
					count++
				}
			}, newCSVSourceReader(test.engine))
			if count != test.want {
				t.Fatalf("diagnostics = %d, want %d", count, test.want)
			}
		})
	}
}

func TestUserAliasDiagnosticsRequireBoundGlobal(t *testing.T) {
	for _, test := range []struct {
		name, header, source, table, config, primary string
		want                                         bool
	}{
		{"unbound", "", "@MAIN\nRETURN\n", "USER_X", "", "", false},
		{"local", "", "@MAIN\n#DIM USER_X\nRETURN\n", "USER_X", "", "", false},
		{"global", "#DIM USER_X,2\n", "@MAIN\nRETURN\n", "USER_X", "", "", true},
		{"rank-mismatch", "#DIM USER_X,2,2\n", "@MAIN\nRETURN\n", "USER_X", "", "", false},
		{"rank-bound", "#DIM USER_X,2,2\n", "@MAIN\nRETURN\n", "USER_X@1", "", "", true},
		{"exact-case-key", "#DIM USER_x,2\n", "@MAIN\nRETURN\n", "USER_X", "Use ERD:YES\nIgnore case:NO\n", "", true},
		{"dotless-key", "#DIM USER_ı,2\n", "@MAIN\nRETURN\n", "USER_I", "", "", false},
		{"aborted-primary", "#DIM USER_X,2\n", "@MAIN\nRETURN\n", "USER_X", "", "0,NAME\n{\n", false},
		{"disabled", "#DIM USER_X,2\n", "@MAIN\nRETURN\n", "USER_X", "Use ERD:NO\n", "", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			config := test.config
			if config == "" {
				config = "Use ERD:YES\n"
			}
			writeFrontendFile(t, filepath.Join(root, "emuera.config"), config)
			writeFrontendFile(t, filepath.Join(root, "ERB", "main.erb"), test.source)
			if test.header != "" {
				writeFrontendFile(t, filepath.Join(root, "ERB", "vars.erh"), test.header)
			}
			primary := test.primary
			if primary == "" {
				primary = "0,NAME\n"
			}
			writeFrontendFile(t, filepath.Join(root, "CSV", test.table+".csv"), primary)
			writeFrontendFile(t, filepath.Join(root, "CSV", test.table+".als"), "bad,NAME\n")
			loaded, err := Load(Request{Root: root, Engine: "emuera-em"})
			if err != nil {
				t.Fatal(err)
			}
			if _, exists := loaded.Project.LoaderFacts().Aliases[test.table]; exists {
				t.Fatalf("custom ALS published name facts: %#v", loaded.Project.LoaderFacts().Aliases[test.table])
			}
			result := semantic.Analyze(loaded.Project, model.Config{Engine: "emuera-em"})
			found := false
			for _, issue := range append(loaded.Candidates, result.Candidates...) {
				if issue.Code == "ERA160" && filepath.Ext(issue.At.File) == ".als" {
					found = true
				}
			}
			if found != test.want {
				t.Fatalf("ALS diagnostic = %v, want %v; frontend=%v semantic=%v", found, test.want, loaded.Candidates, result.Candidates)
			}
		})
	}
}
