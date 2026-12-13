package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestGlobalIncrementPreservesUnrelatedFact(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, op := range []string{"USER_G++", "USER_G--", "++USER_G", "--USER_G"} {
			t.Run(engine+"/"+op, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n#DIM USER_Z\n"), 0o600)
				source := "@MAIN\nUSER_G=0\nUSER_Z=0\nCALL USER_F\nPRINTV 1/USER_Z\nRETURN\n@USER_F\n" + op + "\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil || !hasDiagnostic(result, "ERA146", 5) {
					t.Fatalf("unrelated zero fact was lost: %v, %+v", err, result.Diagnostics)
				}
			})
		}
	}
}

func TestGlobalIncrementCallPost(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, mode := range []string{"command", "expression", "raw"} {
			for _, op := range []string{"USER_G++", "USER_G--", "++USER_G", "--USER_G"} {
				t.Run(engine+"/"+mode+"/"+op, func(t *testing.T) {
					root := t.TempDir()
					mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
					initial := "0"
					if op == "USER_G--" || op == "--USER_G" {
						initial = "2"
					}
					call, header, ending := "CALL USER_F", "@USER_F\n", "RETURN\n"
					if mode == "expression" {
						call, header, ending = "USER_N=USER_F()", "@USER_F()\n#FUNCTION\n", "RETURNF 1\n"
					} else if mode == "raw" {
						call, header, ending = "USER_S = {USER_F()}", "@USER_F()\n#FUNCTION\n", "RETURNF 1\n"
					}
					source := "@MAIN\n#DIM USER_N\n#DIMS USER_S\n#DIM USER_Z\nUSER_G=" + initial + "\nUSER_Z=0\n" + call + "\nIF USER_G==1\nPRINTV 1/USER_Z\nENDIF\nIF USER_G==2\nPRINTL wrong\nENDIF\nRETURN\n" + header + op + "\n" + ending
					mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
					result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
					if err != nil || !hasDiagnostic(result, "ERA200", 8) || !hasDiagnostic(result, "ERA146", 9) || !hasDiagnostic(result, "ERA200", 11) {
						t.Fatalf("increment post: %v, %+v", err, result.Diagnostics)
					}
				})
			}
		}
	}
}

func TestGlobalIncrementCallDoesNotOverrideAssignment(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
	source := "@MAIN\n#DIM USER_Z\nUSER_G=1\nUSER_Z=0\nUSER_G=USER_F()\nIF USER_G==2\nPRINTV 1/USER_Z\nENDIF\nRETURN\n@USER_F()\n#FUNCTION\nUSER_G++\nRETURNF 1\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
	if err != nil || hasDiagnostic(result, "ERA146", 7) {
		t.Fatalf("assignment target overwritten by callee post: %v, %+v", err, result.Diagnostics)
	}
}

func TestComposedGlobalIncrementCallPost(t *testing.T) {
	for _, body := range []string{"USER_G++\nUSER_G++", "SIF 1\nUSER_G++\nUSER_G++", "IF 1\nUSER_G++\nENDIF\nUSER_G++"} {
		t.Run(body, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
			source := "@MAIN\n#DIM USER_Z\nUSER_G=0\nUSER_Z=0\nCALL USER_F\nIF USER_G==2\nPRINTV 1/USER_Z\nENDIF\nIF USER_G!=2\nPRINTV 1/USER_Z\nENDIF\nRETURN\n@USER_F\n" + body + "\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
			if err != nil || !hasDiagnostic(result, "ERA146", 7) || hasDiagnostic(result, "ERA146", 10) {
				t.Fatalf("composed increment post: %v, %+v", err, result.Diagnostics)
			}
		})
	}
}

func TestReturnIncrementCallPost(t *testing.T) {
	for _, call := range []string{"USER_N=USER_F()", "USER_S = {USER_F()}"} {
		t.Run(call, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
			source := "@MAIN\n#DIM USER_N\n#DIMS USER_S\n#DIM USER_Z\nUSER_G=0\nUSER_Z=0\n" + call + "\nIF USER_G==1\nPRINTV 1/USER_Z\nENDIF\nIF USER_G!=1\nPRINTV 1/USER_Z\nENDIF\nRETURN\n@USER_F()\n#FUNCTION\nRETURNF ++USER_G\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
			if err != nil || !hasDiagnostic(result, "ERA146", 9) || hasDiagnostic(result, "ERA146", 12) {
				t.Fatalf("return increment post: %v, %+v", err, result.Diagnostics)
			}
		})
	}
}

func TestNestedNumericIncrementCallPost(t *testing.T) {
	for _, expression := range []string{"1+USER_F()", "ABS(USER_F())"} {
		t.Run(expression, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
			source := "@MAIN\n#DIM USER_N\n#DIM USER_Z\nUSER_G=0\nUSER_Z=0\nUSER_N=" + expression + "\nIF USER_G==1\nPRINTV 1/USER_Z\nENDIF\nIF USER_G!=1\nPRINTV 1/USER_Z\nENDIF\nRETURN\n@USER_F()\n#FUNCTION\nUSER_G++\nRETURNF 1\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
			if err != nil || !hasDiagnostic(result, "ERA146", 8) || hasDiagnostic(result, "ERA146", 11) {
				t.Fatalf("nested call post: %v, %+v", err, result.Diagnostics)
			}
		})
	}
}

func TestOutputIncrementCallPost(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
	source := "@MAIN\n#DIM USER_Z\nUSER_G=0\nUSER_Z=0\nSKIPDISP 0\nPRINTV 1+USER_F()\nIF USER_G==1\nPRINTV 1/USER_Z\nENDIF\nIF USER_G!=1\nPRINTV 1/USER_Z\nENDIF\nRETURN\n@USER_F()\n#FUNCTION\nUSER_G++\nRETURNF 1\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
	if err != nil || !hasDiagnostic(result, "ERA146", 8) || hasDiagnostic(result, "ERA146", 11) {
		t.Fatalf("output call post: %v, %+v", err, result.Diagnostics)
	}
}

func TestConditionalFormattedIncrementCallPost(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, tc := range []struct {
			name, statement, selector, initial, skip string
			want                                     bool
		}{
			{"selected", `PRINTFORM \@USER_T?{USER_F()}#OK\@`, "1", "0", "0", true},
			{"inverted", `PRINTFORM \@USER_T?OK#{USER_F()}\@`, "0", "0", "0", true},
			{"other post", `PRINTFORM \@USER_T?{USER_F()}#OK\@`, "1", "1", "0", false},
			{"skipped arm", `PRINTFORM \@USER_T?{USER_F()}#OK\@`, "0", "0", "0", false},
			{"skipped output", `PRINTFORM \@USER_T?{USER_F()}#OK\@`, "1", "0", "1", false},
		} {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
				source := "@MAIN\n#DIM USER_T\n#DIM USER_Z\nUSER_T=" + tc.selector + "\nUSER_G=" + tc.initial + "\nUSER_Z=0\nSKIPDISP " + tc.skip + "\n" + tc.statement + "\nSKIPDISP 0\nIF USER_G==1\nPRINTV 1/USER_Z\nENDIF\nRETURN\n@USER_F()\n#FUNCTION\nUSER_G++\nRETURNF 1\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil || hasDiagnostic(result, "ERA146", 11) != tc.want {
					t.Fatalf("conditional call post: %v, %+v", err, result.Diagnostics)
				}
			})
		}
	}
}
