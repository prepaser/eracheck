package integration

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestTerminalCallIndexFaultStopsCaller(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, call := range []string{"USER_S = {USER_F()}", "USER_N=USER_F()"} {
			for _, test := range []struct {
				name, index string
				wantIndex   bool
			}{
				{"in range", "1", false},
				{"out of range", "99", true},
			} {
				t.Run(engine+"/"+call+"/"+test.name, func(t *testing.T) {
					root := t.TempDir()
					mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n#DIM USER_Z\n"), 0o600)
					source := "@MAIN\n#DIMS USER_S\n#DIM USER_N\nUSER_G=0\nUSER_Z=1\n" + call + "\nIF USER_G==1\nPRINTV 1/USER_Z\nENDIF\nRETURN\n@USER_F()\n#FUNCTION\n#DIM USER_A,3\n#DIM USER_I\nUSER_G=1\nUSER_Z=0\nUSER_I=" + test.index + "\nRETURNF USER_A:USER_I\n"
					mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
					result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full", Proofs: true})
					condition := false
					for _, diagnostic := range result.Diagnostics {
						condition = condition || diagnostic.Code == "ERA200" && diagnostic.Line == 7 && strings.Contains(diagnostic.Message, "condition is provably")
					}
					if err != nil || hasDiagnostic(result, "ERA138", 18) != test.wantIndex ||
						condition == test.wantIndex || hasDiagnostic(result, "ERA146", 8) == test.wantIndex {
						t.Fatalf("index fault=%v: %v, %+v", test.wantIndex, err, result.Diagnostics)
					}
				})
			}
		}
	}
}

func TestTerminalRawCallStopsFollowingDivision(t *testing.T) {
	for _, test := range []struct {
		name, index, prefix string
		want                bool
	}{
		{"faulting call", "99", "", false},
		{"returning call", "1", "", true},
		{"skipped call", "99", "SIF 0\n", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIMS USER_S\n#DIM USER_Z\nUSER_Z=0\n" + test.prefix + "USER_S = {USER_F()}\nPRINTV 1/USER_Z\nRETURN\n@USER_F()\n#FUNCTION\n#DIM USER_A,3\n#DIM USER_I\nUSER_I=" + test.index + "\nRETURNF USER_A:USER_I\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
			line := 6
			if test.prefix != "" {
				line++
			}
			if err != nil || hasDiagnostic(result, "ERA146", line) != test.want {
				t.Fatalf("following division = %v: %v, %+v", test.want, err, result.Diagnostics)
			}
		})
	}
}

func TestTerminalCallArithmeticFaultStopsCaller(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, call := range []string{"USER_S = {USER_F()}", "USER_N=USER_F()"} {
			for _, op := range []string{"/", "%"} {
				for _, test := range []struct {
					name, divisor string
					want          bool
				}{
					{"zero", "0", false},
					{"nonzero", "1", true},
				} {
					t.Run(engine+"/"+call+"/"+op+"/"+test.name, func(t *testing.T) {
						root := t.TempDir()
						mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n#DIM USER_Z\n"), 0o600)
						source := "@MAIN\n#DIMS USER_S\n#DIM USER_N\nUSER_G=0\nUSER_Z=1\n" + call + "\nIF USER_G==1\nPRINTV 1/USER_Z\nENDIF\nRETURN\n@USER_F()\n#FUNCTION\n#DIM USER_I\nUSER_G=1\nUSER_Z=0\nUSER_I=" + test.divisor + "\nRETURNF 1" + op + "USER_I\n"
						mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
						result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full", Proofs: true})
						condition := false
						for _, diagnostic := range result.Diagnostics {
							condition = condition || diagnostic.Code == "ERA200" && diagnostic.Line == 7 && strings.Contains(diagnostic.Message, "condition is provably")
						}
						if err != nil || condition != test.want || hasDiagnostic(result, "ERA146", 8) != test.want {
							t.Fatalf("following branch = %v: %v, %+v", test.want, err, result.Diagnostics)
						}
					})
				}
			}
		}
	}
}

func TestTerminalCallInSkippedExpression(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		t.Run(engine, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nPRINTV 0&&USER_F()\nPRINTV 1/USER_Z\nRETURN\n@USER_F()\n#FUNCTION\n#DIM USER_A,3\n#DIM USER_I\nUSER_I=99\nRETURNF USER_A:USER_I\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full", Proofs: true})
			if err != nil || !hasDiagnostic(result, "ERA146", 5) {
				t.Fatalf("skipped call changed reachability: %v, %+v", err, result.Diagnostics)
			}
		})
	}
}

func TestTerminalCallUsesAuthenticatedGlobalDivisor(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, call := range []string{"USER_S = {USER_F()}", "USER_N=USER_F()"} {
			for _, op := range []string{"/", "%"} {
				for _, test := range []struct {
					name, divisor string
					want          bool
				}{
					{"zero", "0", false},
					{"nonzero", "1", true},
				} {
					t.Run(engine+"/"+call+"/"+op+"/"+test.name, func(t *testing.T) {
						root := t.TempDir()
						mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n#DIM USER_Z\n#DIM USER_B\n"), 0o600)
						source := "@MAIN\n#DIMS USER_S\n#DIM USER_N\nUSER_G=0\nUSER_Z=" + test.divisor + "\nUSER_B=0\n" + call + "\nIF USER_G==1\nPRINTV 1/USER_B\nENDIF\nRETURN\n@USER_F()\n#FUNCTION\nUSER_G=1\nRETURNF 1" + op + "USER_Z\n"
						mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
						result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full", Proofs: true})
						condition := false
						for _, diagnostic := range result.Diagnostics {
							condition = condition || diagnostic.Code == "ERA200" && diagnostic.Line == 8 && strings.Contains(diagnostic.Message, "condition is provably")
						}
						if err != nil || condition != test.want || hasDiagnostic(result, "ERA146", 9) != test.want {
							t.Fatalf("following branch = %v: %v, %+v", test.want, err, result.Diagnostics)
						}
					})
				}
			}
		}
	}
}

func TestTerminalCallUsesConstantActual(t *testing.T) {
	for _, test := range []struct {
		actual string
		want   bool
	}{{"0", false}, {"1", true}} {
		t.Run(test.actual, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n#DIM USER_B\n"), 0o600)
			source := "@MAIN\n#DIM USER_N\nUSER_B=0\nUSER_G=0\nUSER_N=USER_F(" + test.actual + ")\nIF USER_G==1\nPRINTV 1/USER_B\nENDIF\nRETURN\n@USER_F(USER_I)\n#FUNCTION\n#DIM USER_I\nUSER_G=1\nRETURNF 1/USER_I\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
			if err != nil || hasDiagnostic(result, "ERA146", 7) != test.want || hasDiagnostic(result, "ERA200", 6) != test.want {
				t.Fatalf("following branch = %v: %v, %+v", test.want, err, result.Diagnostics)
			}
		})
	}
}

func TestTerminalCallInFormattedOutputAndNestedExpression(t *testing.T) {
	for _, test := range []struct {
		name, call, skip, divisor string
		branch, following         bool
	}{
		{"formatted fault", "PRINTFORM {USER_F()}", "0", "0", false, false},
		{"formatted returns", "PRINTFORM {USER_F()}", "0", "1", true, true},
		{"formatted skipped", "PRINTFORM {USER_F()}", "1", "0", false, true},
		{"nested fault", "USER_N=ABS(USER_F())", "0", "0", false, false},
		{"nested returns", "USER_N=ABS(USER_F())", "0", "1", true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n#DIM USER_Z\n#DIM USER_B\n"), 0o600)
			source := "@MAIN\n#DIM USER_N\nUSER_B=0\nUSER_G=0\nUSER_Z=" + test.divisor + "\nSKIPDISP " + test.skip + "\n" + test.call + "\nIF USER_G==1\nPRINTV 1/USER_B\nENDIF\nSKIPDISP 0\nPRINTV 1/USER_B\nRETURN\n@USER_F()\n#FUNCTION\nUSER_G=1\nRETURNF 1/USER_Z\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
			if err != nil || hasDiagnostic(result, "ERA146", 9) != test.branch || hasDiagnostic(result, "ERA146", 12) != test.following {
				t.Fatalf("branch/following = %v/%v: %v, %+v", test.branch, test.following, err, result.Diagnostics)
			}
		})
	}
}

func TestConditionalTerminalProofKeepsCompletingCalls(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, call := range []string{"USER_S = {USER_F()}", "USER_N=USER_F()"} {
			for _, test := range []struct {
				name, global, local, initial, callee string
			}{
				{"local shadow", "#DIM USER_Z=1", "#DIM USER_Z\n", "USER_Z=0\n", "RETURNF 1/USER_Z"},
				{"callee overwrite", "#DIM USER_Z", "", "USER_Z=0\n", "USER_Z=1\nRETURNF 1/USER_Z"},
				{"selected safe branch", "#DIM USER_Z", "", "USER_Z=0\n", "RETURNF 1/(1?1#USER_Z)"},
				{"unknown input", "#DIM USER_Z", "", "USER_Z=RAND:2\n", "RETURNF 1/USER_Z"},
			} {
				t.Run(engine+"/"+call+"/"+test.name, func(t *testing.T) {
					root := t.TempDir()
					mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte(test.global+"\n#DIM USER_B\n"), 0o600)
					source := "@MAIN\n#DIMS USER_S\n#DIM USER_N\n" + test.local + "USER_B=0\n" + test.initial + call + "\nPRINTV 1/USER_B\nRETURN\n@USER_F()\n#FUNCTION\n" + test.callee + "\n"
					mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
					result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full", Proofs: true})
					line := 7
					if test.local != "" {
						line++
					}
					if err != nil || !hasDiagnostic(result, "ERA146", line) {
						t.Fatalf("completing call lost following division: %v, %+v", err, result.Diagnostics)
					}
				})
			}
		}
	}
}

func TestTerminalCallUsesAuthenticatedGlobalIndex(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, call := range []string{"USER_S = {USER_F()}", "USER_N=USER_F()"} {
			for _, test := range []struct {
				name, index string
				want        bool
			}{
				{"out of range", "99", false},
				{"in range", "1", true},
			} {
				t.Run(engine+"/"+call+"/"+test.name, func(t *testing.T) {
					root := t.TempDir()
					mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_Z\n#DIM USER_B\n"), 0o600)
					source := "@MAIN\n#DIMS USER_S\n#DIM USER_N\nUSER_Z=" + test.index + "\nUSER_B=0\n" + call + "\nPRINTV 1/USER_B\nRETURN\n@USER_F()\n#FUNCTION\n#DIM USER_A,3\nRETURNF USER_A:USER_Z\n"
					mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
					result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full", Proofs: true})
					if err != nil || hasDiagnostic(result, "ERA146", 7) != test.want {
						t.Fatalf("following division = %v: %v, %+v", test.want, err, result.Diagnostics)
					}
				})
			}
		}
	}
}

func TestTerminalCallUsesGlobalDivisorBeforeReturn(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, call := range []string{"USER_S = {USER_F()}", "USER_N=USER_F()"} {
			for _, test := range []struct {
				name, divisor string
				want          bool
			}{
				{"zero", "0", false},
				{"nonzero", "1", true},
			} {
				t.Run(engine+"/"+call+"/"+test.name, func(t *testing.T) {
					root := t.TempDir()
					mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_Z\n#DIM USER_B\n"), 0o600)
					source := "@MAIN\n#DIMS USER_S\n#DIM USER_N\nUSER_Z=" + test.divisor + "\nUSER_B=0\n" + call + "\nPRINTV 1/USER_B\nRETURN\n@USER_F()\n#FUNCTION\n#DIM USER_I\nUSER_I=1/USER_Z\nRETURNF 1\n"
					mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
					result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full", Proofs: true})
					if err != nil || hasDiagnostic(result, "ERA146", 7) != test.want {
						t.Fatalf("following division = %v: %v, %+v", test.want, err, result.Diagnostics)
					}
				})
			}
		}
	}
}

func TestTerminalCallFaultInOpenWorld(t *testing.T) {
	for _, call := range []string{"USER_S = {USER_F()}", "USER_N=USER_F()"} {
		t.Run(call, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_Z\n#DIM USER_B\n"), 0o600)
			source := "@MAIN\n#DIMS USER_S\n#DIM USER_N\nUSER_Z=0\nUSER_B=0\n" + call + "\nPRINTV 1/USER_B\nRETURN\n@USER_F()\n#FUNCTION\nRETURNF 1/USER_Z\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "open", AnalysisLevel: "full", Proofs: true})
			if err != nil || hasDiagnostic(result, "ERA146", 7) {
				t.Fatalf("following division was not stopped: %v, %+v", err, result.Diagnostics)
			}
		})
	}
}

func TestTerminalCallSequenceCarriesWrites(t *testing.T) {
	for _, tc := range []struct {
		name, call, first, second string
		want                      bool
	}{
		{"write reaches later actual", "PRINTV USER_SET(),USER_FAIL(USER_G)", "USER_G=0\nRETURNF 1", "RETURNF 1/USER_I", true},
		{"write prevents later failure", "PRINTV USER_SET(),USER_FAIL(USER_G)", "USER_G=1\nRETURNF 1", "RETURNF 1/USER_I", false},
		{"early failure skips unknown call", "PRINTV USER_SET(),USER_FAIL(USER_G)", "RETURNF 1/0", "RETURNF UNKNOWN", true},
		{"mixed formatted calls", "PRINTFORM %USER_TEXT()% {USER_FAIL(USER_G)}", "USER_G=0\nRETURNF \"ready\"", "RETURNF 1/USER_I", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
			firstName, directive := "USER_SET", "#FUNCTION"
			if tc.name == "mixed formatted calls" {
				firstName, directive = "USER_TEXT", "#FUNCTIONS"
			}
			source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nUSER_G=1\nSKIPDISP 0\n" + tc.call + "\nPRINTV 1/USER_Z\nRETURN\n@" + firstName + "()\n" + directive + "\n" + tc.first + "\n@USER_FAIL(USER_I)\n#FUNCTION\n#DIM USER_I\n" + tc.second + "\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
			if err != nil || tc.name != "early failure skips unknown call" && hasDiagnostic(result, "ERA146", 6) != tc.want || hasDiagnostic(result, "ERA146", 7) == tc.want {
				t.Fatalf("%v: %+v", err, result.Diagnostics)
			}
		})
	}
}

func TestTerminalNestedCallCarriesGlobalWrite(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
	source := "@MAIN\n#DIM USER_N\n#DIM USER_Z\nUSER_Z=0\nUSER_G=1\nUSER_N=USER_OUTER()\nPRINTV 1/USER_Z\nRETURN\n@USER_OUTER()\n#FUNCTION\nUSER_G=0\nRETURNF USER_INNER()\n@USER_INNER()\n#FUNCTION\nRETURNF 1/USER_G\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
	if err != nil || !hasDiagnostic(result, "ERA146", 6) || hasDiagnostic(result, "ERA146", 7) {
		t.Fatalf("%v: %+v", err, result.Diagnostics)
	}
}
