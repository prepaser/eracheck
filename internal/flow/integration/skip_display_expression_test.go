package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"path/filepath"
	"slices"
	"testing"
)

func TestSkippedPrintExpressionsDoNotReportRuntimeDivision(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(`@MAIN
#DIM USER_ZERO
USER_ZERO = 0
SKIPDISP 1
PRINTV 1 / USER_ZERO
PRINTFORM {1 / USER_ZERO}
PRINTS TOSTR(1 / USER_ZERO)
PRINTFORMS TOSTR(1 / USER_ZERO)
PRINTV USER_PURE()
PRINTFORM {1 / USER_ZERO}
SKIPDISP 0
PRINTV 1 / USER_ZERO
RETURN
@USER_PURE
#FUNCTION
RETURNF 1
`), 0o600)
	for _, engine := range []string{"common", testEngineEM, testEngine1824} {
		t.Run(engine, func(t *testing.T) {
			result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			var lines []int
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA146" {
					lines = append(lines, diagnostic.Line)
				}
			}
			if !slices.Equal(lines, []int{12}) {
				t.Fatalf("division lines = %v: %+v", lines, result.Diagnostics)
			}
		})
	}
}

func TestSkippedPrintStillBuildsArguments(t *testing.T) {
	for _, engine := range []string{"common", testEngineEM, testEngine1824} {
		t.Run(engine, func(t *testing.T) {
			for _, mode := range []string{"YES", "ONCE", "NO"} {
				t.Run(mode, func(t *testing.T) {
					root := t.TempDir()
					mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:"+mode+"\n"), 0o600)
					mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\nSKIPDISP 1\nPRINTV 1 / 0\nPRINTV SQRT(\"x\")\nPRINTV SQRT(-1)\nRETURN\n"), 0o600)
					result, err := AnalyzeWithOptions(root, model.Config{Engine: engine})
					if err != nil {
						t.Fatal(err)
					}
					if !hasDiagnostic(result, "ERA146", 3) || !hasDiagnostic(result, "ERA178", 4) || !hasDiagnostic(result, "ERA178", 5) {
						t.Fatalf("argument construction diagnostics lost: %+v", result.Diagnostics)
					}
				})
			}
		})
	}
}

func TestLoadTimeReductionChecksDeadArrayArguments(t *testing.T) {
	for _, command := range []string{
		"PRINTV USER_ARRAY:2",
		"CALL TARGET(USER_ARRAY:2)",
		"CALLFORM TARGET(USER_ARRAY:2)",
		"PRINTV FINDELEMENT(USER_ARRAY:2,0)",
	} {
		t.Run(command, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:YES\n"), 0o600)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@TARGET(ARG)\nRETURN\n@MAIN\nIF 0\n"+command+"\nENDIF\nRETURN\n"), 0o600)
			mustWriteFile(t, filepath.Join(root, "global.erh"), []byte("#DIM USER_ARRAY, 2 = 0, 0\n"), 0o600)
			for _, engine := range []string{testEngineEM} {
				t.Run(engine, func(t *testing.T) {
					result, err := AnalyzeWithOptions(root, model.Config{Engine: engine})
					if err != nil {
						t.Fatal(err)
					}
					if !hasDiagnostic(result, "ERA138", 5) {
						t.Fatalf("load-time array diagnostic missing: %+v", result.Diagnostics)
					}
				})
			}
		})
	}
	t.Run("GETNUM-skipped-selector", func(t *testing.T) {
		for _, engine := range []string{"common", testEngineEM, testEngine1824} {
			t.Run(engine, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:YES\n"), 0o600)
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\nIF 0\nPRINTV GETNUM(ITEMPRICE,\"KEY\",0 && USER_ARRAY:2)\nENDIF\nRETURN\n"), 0o600)
				mustWriteFile(t, filepath.Join(root, "global.erh"), []byte("#DIM USER_ARRAY, 2 = 0, 0\n"), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine})
				if err != nil {
					t.Fatal(err)
				}
				if hasDiagnostic(result, "ERA137", 3) || hasDiagnostic(result, "ERA138", 3) {
					t.Fatalf("skipped GETNUM selector was treated as constructed: %+v", result.Diagnostics)
				}
			})
		}
	})
	for _, expression := range []string{
		`1 ? 0 # USER_ARRAY:2`,
		`0 ? USER_ARRAY:2 # 0`,
		`(0 && USER_ARRAY:2)`,
		`1 + (1 ? 0 # USER_ARRAY:2)`,
		`0 !& USER_ARRAY:2`,
		`1 !| USER_ARRAY:2`,
	} {
		t.Run("GETNUM-branch-selector-"+expression, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:YES\n"), 0o600)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\nIF 0\nPRINTV GETNUM(ITEMPRICE,\"KEY\","+expression+")\nENDIF\nRETURN\n"), 0o600)
			mustWriteFile(t, filepath.Join(root, "global.erh"), []byte("#DIM USER_ARRAY, 2 = 0, 0\n"), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
			if err != nil {
				t.Fatal(err)
			}
			if hasDiagnostic(result, "ERA137", 3) || hasDiagnostic(result, "ERA138", 3) {
				t.Fatalf("branch selector was treated as definitely constructed: %+v", result.Diagnostics)
			}
		})
	}
	t.Run("GETNUM-evaluated-selector", func(t *testing.T) {
		root := t.TempDir()
		mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:YES\n"), 0o600)
		mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\nIF 0\nPRINTV GETNUM(ITEMPRICE,\"KEY\",USER_ARRAY:2)\nENDIF\nRETURN\n"), 0o600)
		mustWriteFile(t, filepath.Join(root, "global.erh"), []byte("#DIM USER_ARRAY, 2 = 0, 0\n"), 0o600)
		result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
		if err != nil {
			t.Fatal(err)
		}
		if !hasDiagnostic(result, "ERA138", 3) && !hasDiagnostic(result, "ERA137", 3) {
			t.Fatalf("evaluated GETNUM selector diagnostic missing: %+v", result.Diagnostics)
		}
	})
	t.Run("GETNUM-nested-evaluated-selector", func(t *testing.T) {
		root := t.TempDir()
		mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:YES\n"), 0o600)
		mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\nIF 0\nPRINTV 1 + GETNUM(ITEMPRICE,\"KEY\",USER_ARRAY:2)\nENDIF\nRETURN\n"), 0o600)
		mustWriteFile(t, filepath.Join(root, "global.erh"), []byte("#DIM USER_ARRAY, 2 = 0, 0\n"), 0o600)
		result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
		if err != nil {
			t.Fatal(err)
		}
		if !hasDiagnostic(result, "ERA138", 3) && !hasDiagnostic(result, "ERA137", 3) {
			t.Fatalf("nested evaluated GETNUM selector diagnostic missing: %+v", result.Diagnostics)
		}
	})
	t.Run("GETNUM-resource-skipped-selector", func(t *testing.T) {
		root := t.TempDir()
		mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:YES\n"), 0o600)
		mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\nIF 0\nPRINTV GETNUM(ITEMPRICE,\"KEY\",XML_GET(0,TOSTR(USER_ARRAY:2)))\nENDIF\nRETURN\n"), 0o600)
		mustWriteFile(t, filepath.Join(root, "global.erh"), []byte("#DIM USER_ARRAY, 2 = 0, 0\n"), 0o600)
		result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
		if err != nil {
			t.Fatal(err)
		}
		if hasDiagnostic(result, "ERA137", 3) || hasDiagnostic(result, "ERA138", 3) {
			t.Fatalf("resource-skipped GETNUM selector was certified: %+v", result.Diagnostics)
		}
	})
	t.Run("REPLACE-reference-selector", func(t *testing.T) {
		root := t.TempDir()
		mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:YES\n"), 0o600)
		mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\nIF 0\nPRINTV STRCOUNT(REPLACE(\"x\",\"x\",USER_ARRAY:2,1),\".\")\nENDIF\nRETURN\n"), 0o600)
		mustWriteFile(t, filepath.Join(root, "global.erh"), []byte("#DIMS USER_ARRAY, 2 = \"x\", \"y\"\n"), 0o600)
		result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
		if err != nil {
			t.Fatal(err)
		}
		if hasDiagnostic(result, "ERA137", 3) || hasDiagnostic(result, "ERA138", 3) {
			t.Fatalf("REPLACE reference selector was certified: %+v", result.Diagnostics)
		}
	})
	t.Run("GETNUM-dynamic-key-selector", func(t *testing.T) {
		root := t.TempDir()
		mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:YES\n"), 0o600)
		mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\nIF 0\nPRINTV GETNUM(ITEMPRICE,\"KEY\" + USER_TEXT,USER_ARRAY:2)\nENDIF\nRETURN\n"), 0o600)
		mustWriteFile(t, filepath.Join(root, "global.erh"), []byte("#DIMS USER_TEXT = \"x\"\n#DIM USER_ARRAY, 2 = 0, 0\n"), 0o600)
		result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
		if err != nil {
			t.Fatal(err)
		}
		if hasDiagnostic(result, "ERA137", 3) || hasDiagnostic(result, "ERA138", 3) {
			t.Fatalf("dynamic GETNUM key reconstructed selector: %+v", result.Diagnostics)
		}
	})
	t.Run("GETNUM-key-selector", func(t *testing.T) {
		root := t.TempDir()
		mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:YES\n"), 0o600)
		mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\nIF 0\nPRINTV GETNUM(ITEMPRICE,TOSTR(USER_ARRAY:2),0)\nENDIF\nRETURN\n"), 0o600)
		mustWriteFile(t, filepath.Join(root, "global.erh"), []byte("#DIM USER_ARRAY, 2 = 0, 0\n"), 0o600)
		result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
		if err != nil {
			t.Fatal(err)
		}
		if !hasDiagnostic(result, "ERA137", 3) && !hasDiagnostic(result, "ERA138", 3) {
			t.Fatalf("constructed GETNUM key selector diagnostic missing: %+v", result.Diagnostics)
		}
	})
	t.Run("uncertain-condition", func(t *testing.T) {
		root := t.TempDir()
		mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:YES\n"), 0o600)
		mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\n[IF_FEATURE]\nPRINTV USER_ARRAY:2\n[ENDIF]\nRETURN\n"), 0o600)
		mustWriteFile(t, filepath.Join(root, "global.erh"), []byte("#DIM USER_ARRAY, 2 = 0, 0\n"), 0o600)
		result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
		if err != nil {
			t.Fatal(err)
		}
		if hasDiagnostic(result, "ERA137", 3) || hasDiagnostic(result, "ERA138", 3) {
			t.Fatalf("uncertain construction was certified: %+v", result.Diagnostics)
		}
	})
	t.Run("reachable-control", func(t *testing.T) {
		root := t.TempDir()
		mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:YES\n"), 0o600)
		mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\nIF 1\nPRINTV USER_ARRAY:2\nENDIF\nRETURN\n"), 0o600)
		mustWriteFile(t, filepath.Join(root, "global.erh"), []byte("#DIM USER_ARRAY, 2 = 0, 0\n"), 0o600)
		result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
		if err != nil {
			t.Fatal(err)
		}
		if !hasDiagnostic(result, "ERA138", 3) && !hasDiagnostic(result, "ERA137", 3) {
			t.Fatalf("reachable array diagnostic missing: %+v", result.Diagnostics)
		}
	})
}

func TestLoadTimeMetadataBranchChecksSelectedArrayOnly(t *testing.T) {
	for _, test := range []struct {
		name, expression string
		want             bool
	}{
		{"selected", `1 ? USER_ARRAY:2 # 0`, true},
		{"unselected", `1 ? 0 # USER_ARRAY:2`, false},
		{"nested-short-circuit", `1 ? (0 && USER_ARRAY:2) # 0`, false},
		{"nested-conditional", `1 ? (0 ? USER_ARRAY:2 # 0) # 0`, false},
		{"selected-nested-conditional", `0 ? 0 # (1 ? USER_ARRAY:2 # 0)`, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:YES\n"), 0o600)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\nIF 0\nPRINTV GETNUM(ITEMPRICE,\"KEY\","+test.expression+")\nENDIF\nRETURN\n"), 0o600)
			mustWriteFile(t, filepath.Join(root, "global.erh"), []byte("#DIM USER_ARRAY, 2 = 0, 0\n"), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
			if err != nil {
				t.Fatal(err)
			}
			got := hasDiagnostic(result, "ERA138", 3)
			if got != test.want {
				t.Fatalf("selected branch diagnostic = %v, want %v: %+v", got, test.want, result.Diagnostics)
			}
		})
	}
}

func TestLoadTimeNestedMethodConstructionChecks(t *testing.T) {
	for _, command := range []string{
		"PRINTV STRJOIN(USER_TEXT,TOSTR(USER_ARRAY:2),0,1)",
		`PRINTV XML_GET("<root/>",TOSTR(USER_ARRAY:2))`,
	} {
		t.Run(command, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:YES\n"), 0o600)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\nIF 0\n"+command+"\nENDIF\nRETURN\n"), 0o600)
			mustWriteFile(t, filepath.Join(root, "global.erh"), []byte("#DIM USER_ARRAY, 2 = 0, 0\n#DIMS USER_TEXT, 2 = \"a\", \"b\"\n"), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
			if err != nil {
				t.Fatal(err)
			}
			if !hasDiagnostic(result, "ERA138", 3) {
				t.Fatalf("nested method construction diagnostic missing: %+v", result.Diagnostics)
			}
		})
	}
}

func TestForcedCallConstructionIgnoresReduceSetting(t *testing.T) {
	for _, command := range []string{"CALL TARGET(USER_ARRAY:2)", "CALLFORM TARGET(USER_ARRAY:2)"} {
		t.Run(command, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\n"), 0o600)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@TARGET(ARG)\nRETURN\n@MAIN\nIF 0\n"+command+"\nENDIF\nRETURN\n"), 0o600)
			mustWriteFile(t, filepath.Join(root, "global.erh"), []byte("#DIM USER_ARRAY, 2 = 0, 0\n"), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
			if err != nil {
				t.Fatal(err)
			}
			if !hasDiagnostic(result, "ERA138", 5) {
				t.Fatalf("forced call construction diagnostic missing: %+v", result.Diagnostics)
			}
		})
	}
}

func TestForcedControlConstructionIgnoresReduceSetting(t *testing.T) {
	for _, test := range []struct {
		name, source string
	}{
		{"IF", "IF USER_ARRAY:2\nPRINTV 1\nENDIF"},
		{"SIF", "SIF USER_ARRAY:2\nPRINTV 1"},
		{"SELECTCASE", "SELECTCASE USER_ARRAY:2\nCASE 1\nPRINTV 1\nENDSELECT"},
		{"CALLSHARP", "CALLSHARP foo(USER_ARRAY:2)"},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\n"), 0o600)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\nIF 0\n"+test.source+"\nENDIF\nRETURN\n"), 0o600)
			mustWriteFile(t, filepath.Join(root, "global.erh"), []byte("#DIM USER_ARRAY, 2 = 0, 0\n"), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
			if err != nil {
				t.Fatal(err)
			}
			if !hasDiagnostic(result, "ERA138", 3) {
				t.Fatalf("forced %s construction diagnostic missing: %+v", test.name, result.Diagnostics)
			}
		})
	}
}

func TestLoadTimeFormConstructionChecksDeadArrayArguments(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:YES\n"), 0o600)
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\nIF 0\nPRINTFORM {USER_ARRAY:2}\nENDIF\nRETURN\n"), 0o600)
	mustWriteFile(t, filepath.Join(root, "global.erh"), []byte("#DIM USER_ARRAY, 2 = 0, 0\n"), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA138", 3) {
		t.Fatalf("form construction diagnostic missing: %+v", result.Diagnostics)
	}
}

func TestSkippedPrintOmitsExecutionOnlyMethodChecks(t *testing.T) {
	for _, engine := range []string{"common", testEngineEM, testEngine1824} {
		t.Run(engine, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\nSKIPDISP 1\nPRINTV RAND(0)\nSKIPDISP 0\nPRINTV RAND(0)\nRETURN\n"), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: engine})
			if err != nil {
				t.Fatal(err)
			}
			if hasDiagnostic(result, "ERA178", 3) || !hasDiagnostic(result, "ERA178", 5) {
				t.Fatalf("runtime method checks ignore output state: %+v", result.Diagnostics)
			}
		})
	}
}
