package integration

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
)

func TestUnknownUseERDKeepsPossibleTable(t *testing.T) {
	const fixed = "Search subfolders:NO\nAllow SP characters:NO\nUse _Rename.csv file:NO\nSort filenames:NO\nDo not ignore case for functions and attributes:NO\nImitate behavior for RAND:NO\nAllow CALL on event functions:NO\nDo not process triple symbols inside FORM:NO\nAuto TOSTR conversion for user function arguments:NO\nAllow arguments omission for user functions:NO\nDo not auto-complete arguments for character variables:NO\nString variable assignment on valid with string expression:NO\nUse the binary format for saving data:NO\nImitate ERD to VARSIZE dimension specification:NO\nUse _Replace.csv file:YES\nIgnore case:YES\nWhitespace includes full-width space:YES\nAllow overriding system functions:YES\nSystem function override warning:YES\nFont size:18\nDrawing interface:TEXTRENDERER\nReduce argument on load:NO\nString of replacing new line code inside continuation:\" \"\n"
	for _, extension := range []string{"erd", "csv"} {
		for _, mode := range []string{"yes", "no", "unknown", "unknown-both"} {
			t.Run(extension+"/"+mode, func(t *testing.T) {
				root := t.TempDir()
				for _, dir := range []string{"ERB", "CSV"} {
					mustMkdirAll(t, filepath.Join(root, dir), 0o700)
				}
				mustWriteFile(t, filepath.Join(root, "CSV/_fixed.config"), []byte(fixed), 0o600)
				setting := "Use ERD:YES\n"
				if mode == "no" {
					setting = "Use ERD:NO\n"
				}
				configPath := filepath.Join(root, "emuera.config")
				mustWriteFile(t, configPath, []byte(setting), 0o600)
				if mode == "unknown" || mode == "unknown-both" {
					other := filepath.Join(root, "EMUERA.CONFIG")
					mustWriteFile(t, other, []byte("Use ERD:NO\n"), 0o600)
					a, err := os.Stat(configPath)
					if err != nil {
						t.Fatal(err)
					}
					b, err := os.Stat(other)
					if err != nil {
						t.Fatal(err)
					}
					if os.SameFile(a, b) {
						t.Skip("case-insensitive filesystem")
					}
				}
				mustWriteFile(t, filepath.Join(root, "ERB/global.erh"), []byte("#DIM GLOBAL USER_A,2\n#DIM GLOBAL USER_B,2\n"), 0o600)
				mustWriteFile(t, filepath.Join(root, "ERB/main.erb"), []byte("@F(USER_A:\"known\")\nRETURN\n@G(USER_B:\"missing\")\nRETURN\n@MAIN\nRETURN\n"), 0o600)
				table := filepath.Join(root, "ERB/USER_A.erd")
				if extension == "csv" {
					table = filepath.Join(root, "CSV/USER_A.csv")
				}
				mustWriteFile(t, table, []byte("0,known\n"), 0o600)
				if mode == "unknown-both" {
					other := filepath.Join(root, "CSV/USER_A.csv")
					if extension == "csv" {
						other = filepath.Join(root, "ERB/USER_A.erd")
					}
					mustWriteFile(t, other, []byte("1,known\n"), 0o600)
				}
				if mode == "unknown" || mode == "unknown-both" {
					loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em"})
					if err != nil {
						t.Fatal(err)
					}
					count := 0
					for _, source := range loaded.Project.LoaderFacts().UserTableSources {
						if source.Key.Variable != "USER_A" {
							continue
						}
						count++
						if !source.PrimaryUnknown || source.PrimaryExcluded || source.CompanionUnknown {
							t.Fatalf("incorrect table uncertainty: %+v", source)
						}
					}
					want := 1
					if mode == "unknown-both" {
						want = 2
					}
					if count != want {
						t.Fatalf("possible USER_A sources = %d, want %d", count, want)
					}
					for key, table := range loaded.Project.LoaderFacts().ERDNameTables.Tables {
						if key.Variable == "USER_A" && !table.SourceAmbiguous {
							t.Fatalf("possible source became definite: %+v", table)
						}
					}
				}
				result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em"})
				if err != nil {
					t.Fatal(err)
				}
				if hasDiagnostic(result, "ERA176", 1) != (mode == "no") || !hasDiagnostic(result, "ERA176", 3) {
					t.Fatalf("unexpected table certainty: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestRepeatedElsePreservesNativeRecovery(t *testing.T) {
	for _, test := range []struct {
		name, extra string
		division    bool
	}{
		{"valid", "", true},
		{"repeated else", "[ELSE]\n", false},
		{"elseif after else", "[ELSEIF EXTRA]\n", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "main.erb"), []byte("@MAIN\n[IF MISSING]\n[IF FEATURE]\nPRINTL selected\n[ELSE]\nPRINTL skipped\n"+test.extra+"[ENDIF]\n[ENDIF]\nPRINTV 1/0\nRETURN\n"), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", Defines: map[string]bool{"FEATURE": true}})
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, diagnostic := range result.Diagnostics {
				found = found || diagnostic.Code == "ERA146"
			}
			if found != test.division {
				t.Fatalf("unexpected recovery: %+v", result.Diagnostics)
			}
		})
	}
}
