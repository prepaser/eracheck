package integration

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestFormattedOutputResolvesShadowedReturnType(t *testing.T) {
	for _, statement := range []string{`PRINTFORM %STRLENS("a")%`, `PRINTS @"%STRLENS("a")%"`} {
		t.Run(statement, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Allow overriding system functions:YES\nReduce argument on load:NO\n"), 0o600)
			source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nSKIPDISP 0\n" + statement + "\nPRINTV 1/USER_Z\nRETURN\n@STRLENS(ARGS)\n#FUNCTIONS\nRETURNF \"a\"\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
			if err != nil || !hasDiagnostic(result, "ERA146", 6) {
				t.Fatalf("shadowed return: %v, %+v", err, result.Diagnostics)
			}
		})
	}
}

func TestGeneratedFormattedEffectsFollowEvaluationOrder(t *testing.T) {
	for _, test := range []struct {
		name, command string
	}{
		{"separate operands", `PRINTV STRLENS(STRFORM("{++USER_Z}")),STRLENS(STRFORM("{1/USER_Z}")),1`},
		{"concatenated", `PRINTS STRFORM("{++USER_Z}")+STRFORM("{1/USER_Z}")`},
		{"raw fields", `PRINTFORM %STRFORM("{++USER_Z}")%%STRFORM("{1/USER_Z}")%`},
	} {
		for _, initial := range []int{-2, -1} {
			for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
				t.Run(fmt.Sprintf("%s/%d/%s", test.name, initial, engine), func(t *testing.T) {
					source := fmt.Sprintf("@MAIN\n#DIM USER_Z\n#DIM USER_L\nUSER_Z=%d\nSKIPDISP 0\n%s\nUSER_L=0\nPRINTV 1/USER_L\nRETURN\n", initial, test.command)
					result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
					failure, tail := initial == -1, initial == -2
					if hasDiagnostic(result, "ERA146", 6) != failure || hasDiagnostic(result, "ERA146", 8) != tail {
						t.Fatalf("formatted failure=%t, tail=%t: %+v", failure, tail, result.Diagnostics)
					}
				})
			}
		}
	}
}

func TestGeneratedOutputDoesNotAssumeShadowedStrformEffects(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Allow overriding system functions:YES\n"), 0o600)
	source := "@MAIN\n#DIM USER_Z\n#DIM USER_L\nUSER_Z=-1\nUSER_L=0\nSKIPDISP 0\n" +
		`PRINTV STRLENS(STRFORM("{++USER_Z}")),1/USER_Z` + "\nPRINTV 1/USER_L\nRETURN\n@STRFORM(ARGS)\n#FUNCTIONS\nRETURNF \"literal\"\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
	if err != nil || hasDiagnostic(result, "ERA146", 7) || !hasDiagnostic(result, "ERA146", 8) {
		t.Fatalf("shadowed generated output: %v, %+v", err, result.Diagnostics)
	}
}

func TestPrintFormsVariantsTrackGeneratedMutation(t *testing.T) {
	for _, command := range []string{"PRINTFORMS", "PRINTFORMSL", "PRINTFORMSW", "PRINTFORMSK", "PRINTSINGLEFORMS", "PRINTSINGLEFORMSK"} {
		for _, tracked := range []bool{false, true} {
			for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
				t.Run(fmt.Sprintf("%s/tracked=%t/%s", command, tracked, engine), func(t *testing.T) {
					setup, argument := "", `"{++USER_Z}"`
					if tracked {
						setup, argument = "USER_S '= \"{++USER_Z}\"\n", "USER_S"
					}
					source := "@MAIN\n#DIM USER_Z\n#DIMS USER_S\nUSER_Z=-1\n" + setup + "SKIPDISP 0\n" + command + " " + argument + "\nSKIPDISP 0\nPRINTV 1/USER_Z\nRETURN\n"
					result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
					line := 8
					if tracked {
						line++
					}
					if !hasDiagnostic(result, "ERA146", line) {
						t.Fatalf("generated mutation: %+v", result.Diagnostics)
					}
				})
			}
		}
	}
}

func TestPrintSingleFormsFailureStopsContinuation(t *testing.T) {
	for _, command := range []string{"PRINTSINGLEFORMS", "PRINTSINGLEFORMSK"} {
		for _, initial := range []int{0, 1} {
			for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
				t.Run(fmt.Sprintf("%s/%d/%s", command, initial, engine), func(t *testing.T) {
					source := fmt.Sprintf("@MAIN\n#DIM USER_Z\n#DIM USER_L\nUSER_Z=%d\nSKIPDISP 0\n%s \"{1/USER_Z}\"\nUSER_L=0\nPRINTV 1/USER_L\nRETURN\n", initial, command)
					result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
					if hasDiagnostic(result, "ERA146", 6) != (initial == 0) || hasDiagnostic(result, "ERA146", 8) != (initial != 0) {
						t.Fatalf("generated output: %+v", result.Diagnostics)
					}
				})
			}
		}
	}
}

func TestFormattedArgumentConstructionStopsBeforeReduction(t *testing.T) {
	for _, command := range []string{`PRINTFORM %1%{1/0}`, `PRINTFORM {STRLENS(1)}{1/0}`} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(command+"/"+engine, func(t *testing.T) {
				source := "@MAIN\n#DIM USER_L\nSKIPDISP 0\n" + command + "\nUSER_L=0\nPRINTV 1/USER_L\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if hasDiagnostic(result, "ERA146", 4) || hasDiagnostic(result, "ERA146", 6) {
					t.Fatalf("construction failure: %+v", result.Diagnostics)
				}
				if !hasDiagnostic(result, "ERA159", 4) && !hasDiagnostic(result, "ERA178", 4) {
					t.Fatalf("missing type failure: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestFormattedFailuresEndOutput(t *testing.T) {
	for _, test := range []struct {
		name, setup, output string
		code                string
	}{
		{"negative width", "USER_W=-1\nUSER_Z=0\n", `PRINTFORM {1,USER_W}{1/USER_Z}`, "ERA156"},
		{"quoted mutation", "USER_W=1\nUSER_Z=-1\n", `PRINTS @"{++USER_Z}{1/USER_Z}"`, "ERA146"},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(test.name+"/"+engine, func(t *testing.T) {
				source := "@MAIN\n#DIM USER_W\n#DIM USER_Z\n#DIM USER_L\n" + test.setup + "SKIPDISP 0\n" + test.output + "\nUSER_L=0\nPRINTV 1/USER_L\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if !hasDiagnostic(result, test.code, 8) || hasDiagnostic(result, "ERA146", 10) {
					t.Fatalf("first failure: %+v", result.Diagnostics)
				}
			})
		}
	}
}
