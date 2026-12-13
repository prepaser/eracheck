package integration

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestTerminalOutputCallFollowsConstantPrefix(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, test := range []struct {
			name, args string
			skip       bool
			failure    bool
		}{
			{"first", "USER_F(),0", false, true},
			{"middle", "0,USER_F(),1", false, true},
			{"last", "1,USER_F()", false, true},
			{"computed prefix", "1+2,USER_F()", false, true},
			{"earlier failure", "1/0,USER_F()", false, false},
			{"lazy", "0&&USER_F()", false, false},
			{"skipped", "0,USER_F()", true, false},
			{"unknown prefix", "RAND(2),USER_F()", false, false},
		} {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
				src := fmt.Sprintf("@MAIN\n#DIM USER_Z\nSKIPDISP %d\nUSER_G=0\nPRINTV %s\nSKIPDISP 0\nUSER_Z=0\nPRINTV 1/USER_Z\nRETURN\n@USER_F\n#FUNCTION\nRETURNF 1/USER_G\n", boolInt(test.skip), test.args)
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(src), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full", Proofs: true})
				if err != nil {
					t.Fatal(err)
				}
				if got := hasDiagnostic(result, "ERA146", 5); test.failure && !got {
					t.Fatalf("missing first call failure: %+v", result.Diagnostics)
				}
				if test.failure && hasDiagnostic(result, "ERA146", 8) {
					t.Fatalf("unreachable tail reported: %+v", result.Diagnostics)
				}
				if (test.skip || test.name == "lazy") && !hasDiagnostic(result, "ERA146", 8) {
					t.Fatalf("missing reachable tail: %+v", result.Diagnostics)
				}
				if test.name == "earlier failure" {
					for _, diagnostic := range result.Diagnostics {
						if diagnostic.Code == "ERA146" && strings.Contains(diagnostic.Message, "USER_F") {
							t.Fatalf("reported an unreached call: %+v", result.Diagnostics)
						}
					}
				}
			})
		}
	}
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func TestTerminalOutputCallAuthenticatesActuals(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, test := range []struct {
			name, operation string
			failure         bool
		}{
			{"literal", "PRINTV 0,USER_F(2)", true},
			{"expression", "PRINTV USER_F(1+1),0", true},
			{"lazy", "PRINTV 0&&USER_F(2)", false},
		} {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
				source := "@MAIN\n#DIM USER_Z\nSKIPDISP 0\nUSER_G=0\n" + test.operation +
					"\nUSER_Z=0\nPRINTV 1/USER_Z\nRETURN\n@USER_F(USER_A)\n#FUNCTION\n#DIM USER_A\nRETURNF 1/USER_G\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full", Proofs: true})
				if err != nil {
					t.Fatal(err)
				}
				if hasDiagnostic(result, "ERA146", 5) != test.failure || hasDiagnostic(result, "ERA146", 7) == test.failure {
					t.Fatalf("diagnostics = %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestTerminalOutputCallRequiresProvenDisplayState(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		t.Run(engine, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
			source := "@MAIN\n#DIM USER_Z\nUSER_G=0\nSKIPDISP FLAG:0\nPRINTV 0,USER_F()\nSKIPDISP 0\nUSER_Z=0\nPRINTV 1/USER_Z\nRETURN\n@USER_F\n#FUNCTION\nRETURNF 1/USER_G\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full", Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			if hasDiagnostic(result, "ERA146", 5) || !hasDiagnostic(result, "ERA146", 8) {
				t.Fatalf("conditional display path was not preserved: %+v", result.Diagnostics)
			}
		})
	}
}

func TestFormattedCallBindsNumericActuals(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, test := range []struct {
			name, operation string
			skip, fail      bool
		}{
			{"formatted failure", "PRINTFORM {USER_F(0)}", false, true},
			{"line failure", "PRINTFORML {USER_F(0)}", false, true},
			{"constant prefix", "PRINTFORM {1}{USER_F(0)}", false, true},
			{"nested arithmetic", "PRINTFORM {2+USER_F(0)*3}", false, true},
			{"value line", "PRINTVL USER_F(0)", false, true},
			{"single value", "PRINTSINGLEV USER_F(0)", false, true},
			{"constant expression", "PRINTFORM {USER_F(2-2)}", false, true},
			{"width", "PRINTFORM {USER_F(0),3}", false, true},
			{"alignment", "PRINTFORM {USER_F(0),3,LEFT}", false, true},
			{"remainder", "PRINTFORM {USER_F(1%1)}", false, true},
			{"string conversion", "PRINTFORM %TOSTR(USER_F(0))%", false, true},
			{"skipped conversion", "PRINTFORM %TOSTR(USER_F(0))%", true, false},
			{"safe", "PRINTFORM {USER_F(1)}", false, false},
			{"skip", "PRINTFORM {USER_F(0)}", true, false},
		} {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				root := t.TempDir()
				source := fmt.Sprintf("@MAIN\n#DIM USER_N\nSKIPDISP %d\n%s\nSKIPDISP 0\nUSER_N=0\nPRINTV 1/USER_N\nRETURN\n@USER_F(USER_A)\n#FUNCTION\n#DIM USER_A\nRETURNF 1/USER_A\n", boolInt(test.skip), test.operation)
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full", Proofs: true})
				if err != nil {
					t.Fatal(err)
				}
				if hasDiagnostic(result, "ERA146", 4) != test.fail || hasDiagnostic(result, "ERA146", 7) == test.fail {
					t.Fatalf("diagnostics = %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestDynamicFormContextualFailure(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, test := range []struct {
			name, command, target string
			input                 int
			failure, tail         bool
		}{
			{"call failure", "CALLFORM", "USER_F", 0, true, false},
			{"try failure", "TRYCALLFORM", "USER_F", 0, true, false},
			{"safe", "CALLFORM", "USER_F", 1, false, true},
			{"missing optional", "TRYCALLFORM", "USER_MISSING", 0, false, true},
		} {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
				source := fmt.Sprintf("@MAIN\n#DIMS USER_TARGET\n#DIM USER_Z\nSKIPDISP 0\nUSER_G=%d\nUSER_TARGET '= \"%s\"\n%s %%USER_TARGET%%\nUSER_Z=0\nPRINTV 1/USER_Z\nRETURN\n@USER_F\n#DIM USER_R\nUSER_R=1/USER_G\nRETURN\n", test.input, test.target, test.command)
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full", Proofs: true})
				if err != nil {
					t.Fatal(err)
				}
				if hasDiagnostic(result, "ERA146", 7) != test.failure || hasDiagnostic(result, "ERA146", 9) != test.tail {
					t.Fatalf("diagnostics = %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestDynamicFormContextualActuals(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, operation := range []string{"CALLFORM", "TRYCALLFORM"} {
			for _, value := range []int{0, 1} {
				t.Run(fmt.Sprintf("%s/%s/%d", engine, operation, value), func(t *testing.T) {
					root := t.TempDir()
					source := fmt.Sprintf("@MAIN\n#DIMS USER_TARGET\n#DIM USER_Z\nSKIPDISP 0\nUSER_TARGET '= \"USER_F\"\n%s %%USER_TARGET%%,%d\nUSER_Z=0\nPRINTV 1/USER_Z\nRETURN\n@USER_F(USER_A)\n#DIM USER_A\n#DIM USER_R\nUSER_R=1/USER_A\nRETURN\n", operation, value)
					mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
					result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full", Proofs: true})
					if err != nil {
						t.Fatal(err)
					}
					if hasDiagnostic(result, "ERA146", 6) != (value == 0) || hasDiagnostic(result, "ERA146", 8) != (value == 1) {
						t.Fatalf("diagnostics = %+v", result.Diagnostics)
					}
				})
			}
		}
	}
}

func TestTerminalCallUsesDeclaredDefault(t *testing.T) {
	for _, call := range []string{"PRINTFORM {USER_F()}", "PRINTV USER_F()", "TRYCALL USER_F"} {
		for _, initial := range []int{0, 1} {
			body := "\n#FUNCTION\n#DIM USER_X\nRETURNF 1/USER_X\n"
			if call == "TRYCALL USER_F" {
				body = "\n#DIM USER_X\n#DIM USER_R\nUSER_R=1/USER_X\nRETURN\n"
			}
			source := fmt.Sprintf("@MAIN\n#DIM USER_Z\nSKIPDISP 0\n%s\nUSER_Z=0\nPRINTV 1/USER_Z\nRETURN\n@USER_F(USER_X=%d)%s", call, initial, body)
			result := analyzeSource(t, source, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
			if hasDiagnostic(result, "ERA146", 4) != (initial == 0) || hasDiagnostic(result, "ERA146", 6) != (initial == 1) {
				t.Fatalf("%s default %d: %+v", call, initial, result.Diagnostics)
			}
		}
	}
}
