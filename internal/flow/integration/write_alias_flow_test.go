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

func TestOrdinaryZeroAliasInExpressions(t *testing.T) {
	for _, tc := range []struct {
		name, setup, expression, code string
	}{
		{"scalar to zero", "USER_N=0", "PRINTV 1/USER_N:0", "ERA146"},
		{"zero to scalar", "USER_N:0=0", "PRINTV 1/USER_N", "ERA146"},
		{"scalar condition", "USER_N:0=2", "IF USER_N==10\nPRINTL impossible\nENDIF", "ERA200"},
		{"zero condition", "USER_N=2", "IF USER_N:0==10\nPRINTL impossible\nENDIF", "ERA200"},
		{"different branch values", "IF ARG\nUSER_N=1\nELSE\nUSER_N:0=2\nENDIF", "IF USER_N<0\nPRINTL impossible\nENDIF", "ERA200"},
		{"different branch values reversed", "IF ARG\nUSER_N:0=1\nELSE\nUSER_N=2\nENDIF", "IF USER_N:0<0\nPRINTL impossible\nENDIF", "ERA200"},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			for _, proofs := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/proofs=%t", tc.name, engine, proofs), func(t *testing.T) {
					source := "@MAIN(ARG)\n#DIM USER_N,2\n" + tc.setup + "\n" + tc.expression + "\nRETURN\n"
					result := analyzeSource(t, source, model.Config{Engine: engine, AnalysisLevel: "full", Proofs: proofs})
					line := 3 + strings.Count(tc.setup, "\n") + 1
					if !hasDiagnostic(result, tc.code, line) {
						t.Fatalf("missing %s at %d: %+v", tc.code, line, result.Diagnostics)
					}
				})
			}
		}
	}
}

func TestCharacterScalarWritesRespectTarget(t *testing.T) {
	for _, test := range []struct {
		name, setup, target string
		missing             bool
	}{
		{"different slot", "TARGET=1\nNAME:0 '= \"MISSING\"\nNAME '= \"KNOWN\"", "NAME:0", true},
		{"same slot", "TARGET=0\nNAME:0 '= \"MISSING\"\nNAME '= \"KNOWN\"", "NAME:0", false},
		{"different slot reverse", "TARGET=1\nNAME '= \"MISSING\"\nNAME:0 '= \"KNOWN\"", "NAME", true},
		{"same slot reverse", "TARGET=0\nNAME '= \"MISSING\"\nNAME:0 '= \"KNOWN\"", "NAME", false},
		{"target changed", "TARGET=0\nNAME '= \"MISSING\"\nTARGET=1", "NAME", false},
		{"unknown target", "NAME:0 '= \"MISSING\"\nTARGET=ARG\nNAME '= \"KNOWN\"", "NAME:0", false},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(test.name+"/"+engine, func(t *testing.T) {
				src := "@MAIN(ARG)\nADDVOIDCHARA\nADDVOIDCHARA\n" + test.setup + "\nCALLFORM %" + test.target + "%\nRETURN\n@KNOWN\nRETURN\n"
				result := analyzeSource(t, src, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				line := 4 + strings.Count(test.setup, "\n") + 1
				if got := hasDiagnostic(result, "ERA100", line); got != test.missing {
					t.Fatalf("missing target=%v want %v: %+v", got, test.missing, result.Diagnostics)
				}
			})
		}
	}
}

func TestInvalidStorageDoesNotSupplyValues(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, tc := range []struct {
			name, source string
			code         string
			line         int
			faultLine    int
		}{
			{"missing character", "@MAIN\nDELALLCHARA\nTARGET=0\nNAME:0 '= \"MISSING\"\nCALLFORM %NAME:0%\nRETURN\n", "ERA100", 5, 4},
			{"character index beyond count", "@MAIN\nDELALLCHARA\nADDVOIDCHARA\nNAME:1 '= \"MISSING\"\nCALLFORM %NAME:1%\nRETURN\n", "ERA100", 5, 4},
			{"negative character index", "@MAIN\nNAME:(-1) '= \"MISSING\"\nCALLFORM %NAME:(-1)%\nRETURN\n", "ERA100", 3, 2},
			{"multidimensional scalar", "@MAIN\n#DIM USER_N,2,2\nUSER_N=5\nPRINTV 1/(USER_N-5)\nRETURN\n", "ERA146", 4, 3},
			{"missing last index", "@MAIN\n#DIM USER_N,2,2\nUSER_N:1=5\nPRINTV 1/(USER_N:1-5)\nRETURN\n", "ERA146", 4, 3},
			{"multidimensional string", "@MAIN\n#DIMS USER_S,2,2\nUSER_S '= \"MISSING\"\nCALLFORM %USER_S%\nRETURN\n", "ERA100", 4, 3},
		} {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				result := analyzeSource(t, tc.source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if hasDiagnostic(result, tc.code, tc.line) {
					t.Fatalf("invalid storage established a later value: %+v", result.Diagnostics)
				}
				if !hasDiagnostic(result, "ERA156", tc.faultLine) {
					t.Fatalf("missing invalid storage diagnostic: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestSystemNoTargetDoesNotResolveCharacterName(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		root := t.TempDir()
		mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\nADDVOIDCHARA\nTARGET=0\nNAME:0 '= \"MISSING\"\nCALLFORM %NAME%\nRETURN\n"), 0o600)
		mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("キャラクタ変数の引数を補完しない:YES\n"), 0o600)
		result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
		if err != nil {
			t.Fatal(err)
		}
		if hasDiagnostic(result, "ERA100", 5) {
			t.Fatalf("%s: implicit target was disabled: %+v", engine, result.Diagnostics)
		}
		if !hasDiagnostic(result, "ERA156", 5) {
			t.Errorf("%s: missing disabled implicit selector diagnostic: %+v", engine, result.Diagnostics)
		}
		mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\nADDVOIDCHARA\nTARGET=0\nNAME:0 '= \"MISSING\"\nCALLFORM %NAME:0%\nRETURN\n"), 0o600)
		result, err = AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
		if err != nil || !hasDiagnostic(result, "ERA100", 5) || hasDiagnostic(result, "ERA156", 5) {
			t.Fatalf("%s: explicit selector was rejected: %+v, %v", engine, result.Diagnostics, err)
		}
	}
}

func TestSystemNoTargetCharacterArrayAliases(t *testing.T) {
	for _, variable := range []string{"BASE", "USER_VALUES"} {
		for _, tc := range []struct {
			name, setting, write, read string
			want                       bool
			faultLine                  int
		}{
			{"disabled read", "YES", ":0:0", ":0", false, 6},
			{"disabled write", "YES", ":0", ":0:0", false, 5},
			{"disabled explicit", "YES", ":0:0", ":0:0", true, 0},
			{"enabled read", "NO", ":0:0", ":0", true, 0},
			{"enabled write", "NO", ":0", ":0:0", true, 0},
		} {
			t.Run(variable+"/"+tc.name, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("SystemNoTarget:"+tc.setting+"\n"), 0o600)
				mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM CHARADATA USER_VALUES,2\n"), 0o600)
				source := fmt.Sprintf("@MAIN\nDELALLCHARA\nADDVOIDCHARA\nTARGET=0\n%s%s=7\nIF %s%s==7\nPRINTL FOUND\nENDIF\nRETURN\n", variable, tc.write, variable, tc.read)
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-1824", World: "closed", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				if got := hasDiagnostic(result, "ERA200", 6); (variable == "BASE" || !tc.want) && got != tc.want {
					t.Fatalf("condition proof=%v, want %v: %+v", got, tc.want, result.Diagnostics)
				}
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code == "ERA156" && diagnostic.Line != tc.faultLine {
						t.Fatalf("unexpected implicit selector diagnostic: %+v", diagnostic)
					}
				}
				if tc.faultLine != 0 && !hasDiagnostic(result, "ERA156", tc.faultLine) {
					t.Fatalf("missing implicit selector diagnostic: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestCharacterArraySlotAvailability(t *testing.T) {
	for _, tc := range []struct {
		name, target, reference string
		want                    bool
	}{
		{"implicit invalid", "1", "BASE:0", false},
		{"implicit valid", "0", "BASE:0", true},
		{"explicit invalid", "0", "BASE:1:0", false},
		{"explicit valid", "0", "BASE:0:0", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := fmt.Sprintf("@MAIN\nDELALLCHARA\nADDVOIDCHARA\nTARGET=%s\n%s=7\nIF %s==7\nPRINTL FOUND\nENDIF\nRETURN\n", tc.target, tc.reference, tc.reference)
			result := analyzeSource(t, source, model.Config{Engine: "emuera-1824", World: "closed", AnalysisLevel: "full"})
			if hasDiagnostic(result, "ERA156", 5) == tc.want {
				t.Errorf("unexpected character slot result: %+v", result.Diagnostics)
			}
			if got := hasDiagnostic(result, "ERA200", 6); got != tc.want {
				t.Fatalf("condition proof=%v, want %v: %+v", got, tc.want, result.Diagnostics)
			}
		})
	}
}

func TestSystemNoTargetUsesEngineConfigNames(t *testing.T) {
	for _, tc := range []struct {
		engine, setting, want string
	}{
		{"emuera-em", "SystemNoTarget", "ERA100"},
		{"emuera-em", "Do not auto-complete arguments for character variables", "ERA156"},
		{"emuera-em", "キャラクタ変数の引数を補完しない", "ERA156"},
		{"emuera-1824", "SystemNoTarget", "ERA156"},
		{"emuera-1824", "Do not auto-complete arguments for character variables", "ERA100"},
		{"emuera-1824", "キャラクタ変数の引数を補完しない", "ERA156"},
	} {
		t.Run(tc.engine+"/"+tc.setting, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\nADDVOIDCHARA\nTARGET=0\nNAME:0 '= \"MISSING\"\nCALLFORM %NAME%\nRETURN\n"), 0o600)
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte(tc.setting+":YES\n"), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: tc.engine, World: "closed", AnalysisLevel: "full"})
			if err != nil || !hasDiagnostic(result, tc.want, 5) {
				t.Fatalf("diagnostic %s absent: %+v, %v", tc.want, result.Diagnostics, err)
			}
		})
	}
}

func TestWideCharacterIndexDoesNotProduceFalseBoundsDiagnostic(t *testing.T) {
	for _, selector := range []string{"4294967296", "(-4294967296)"} {
		source := "@MAIN\nDELALLCHARA\nADDVOIDCHARA\nNAME:" + selector + " '= \"VALUE\"\nRETURN\n"
		result := analyzeSource(t, source, model.Config{World: "closed", AnalysisLevel: "full"})
		if hasDiagnostic(result, "ERA156", 4) {
			t.Fatalf("wrapped index %s was reported out of range: %+v", selector, result.Diagnostics)
		}
	}
}
