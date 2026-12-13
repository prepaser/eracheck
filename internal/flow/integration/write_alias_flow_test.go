package integration

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestOrdinaryZeroAliasWritesDoNotInventReachability(t *testing.T) {
	for _, test := range []struct {
		name, initial, mutation, read string
		live                          bool
	}{
		{"assignment", "DATA_VALUES = 0", "DATA_VALUES:0 = 1", "DATA_VALUES", false},
		{"compound", "DATA_VALUES = 0", "DATA_VALUES:0 += 1", "DATA_VALUES", false},
		{"increment", "DATA_VALUES = 0", "DATA_VALUES:0++", "DATA_VALUES", false},
		{"expression increment", "DATA_VALUES = 0", "RESULT = DATA_VALUES:0++", "DATA_VALUES", false},
		{"bit mutation", "DATA_VALUES = 0", "SETBIT DATA_VALUES:0, 0", "DATA_VALUES", false},
		{"scalar write", "DATA_VALUES:0 = 0", "DATA_VALUES = 1", "DATA_VALUES:0", false},
		{"second element", "DATA_VALUES = 0", "DATA_VALUES:1 = 1", "DATA_VALUES", true},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			for _, level := range []string{model.AnalysisLevelMedium, model.AnalysisLevelFull} {
				t.Run(test.name+"/"+engine+"/"+string(level), func(t *testing.T) {
					root := t.TempDir()
					mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM DATA_VALUES,2\n#DIM ZERO\n"), 0o644)
					source := fmt.Sprintf("@MAIN\nZERO = 0\n%s\n%s\nIF %s == 0\nPRINTV 1 / ZERO\nENDIF\nRETURN\n", test.initial, test.mutation, test.read)
					mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o644)
					result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, AnalysisLevel: level})
					if err != nil {
						t.Fatal(err)
					}
					if got := hasDiagnostic(result, "ERA146", 6); got != test.live {
						t.Fatalf("division=%v, want %v: %#v", got, test.live, result.Diagnostics)
					}
					for _, diagnostic := range result.Diagnostics {
						if !test.live && diagnostic.Code == "ERA200" && strings.Contains(diagnostic.Message, "provably true") {
							t.Fatalf("stale alias certified: %#v", diagnostic)
						}
					}
				})
			}
		}
	}
}

func TestExactOrdinaryNameDoesNotUseBuiltinCharacterAliases(t *testing.T) {
	for _, name := range []string{"cflag", "uflag"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Ignore case:NO\n"), 0o644)
			mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte(fmt.Sprintf("#DIM %s,2\n#DIM ZERO\n", name)), 0o644)
			source := fmt.Sprintf("@MAIN\nZERO = 0\n%s = 0\n%s:0 = 1\nIF %s == 0\nPRINTV 1 / ZERO\nENDIF\nRETURN\n", name, name, name)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o644)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em"})
			if err != nil {
				t.Fatal(err)
			}
			if hasDiagnostic(result, "ERA146", 6) {
				t.Fatalf("ordinary zero alias was treated as character data: %#v", result.Diagnostics)
			}
		})
	}
}

func TestSourceCharacterImplicitAccessDoesNotReuseAnotherTarget(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		t.Run(engine, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM CHARADATA USER_VALUES,2\n#DIM ZERO\n"), 0o644)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\nDELALLCHARA\nADDVOIDCHARA\nADDVOIDCHARA\nZERO = 0\nTARGET = 0\nUSER_VALUES:0 = 0\nTARGET = 1\nUSER_VALUES:0 = 1\nTARGET = 0\nIF USER_VALUES:0 == 1\nPRINTV 1 / ZERO\nENDIF\nRETURN\n"), 0o644)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: engine})
			if err != nil {
				t.Fatal(err)
			}
			if hasDiagnostic(result, "ERA146", 12) {
				t.Fatalf("another character's value exposed a false branch: %#v", result.Diagnostics)
			}
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA200" && strings.Contains(diagnostic.Message, "provably true") {
					t.Fatalf("another character's value was certified: %#v", diagnostic)
				}
			}
		})
	}
}
