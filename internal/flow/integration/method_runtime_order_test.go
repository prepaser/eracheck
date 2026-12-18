package integration

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestRuntimeMethodArgumentOrder(t *testing.T) {
	tests := []struct {
		name, declarations, setup, expression, message string
		want                                           bool
		firstFault                                     string
	}{
		{"rgb blocked", "#DIM USER_X\n", "USER_X=256\n", "COLOR_FROMRGB(USER_X,256,0)", "argument 2", false, "ERA178:argument 1"},
		{"rgb reached", "#DIM USER_X\n", "USER_X=1\n", "COLOR_FROMRGB(USER_X,256,0)", "argument 2", true, ""},
		{"rgb unknown", "#DIM USER_X\n", "USER_X=RAND:300\n", "COLOR_FROMRGB(USER_X,256,0)", "argument 2", false, ""},
		{"regex blocked", "#DIMS USER_A,3\n#DIM USER_I\n", "USER_I=4\n", `FINDELEMENT(USER_A,"(",USER_I,3)`, "regular expression", false, "ERA178:argument 3"},
		{"regex reached", "#DIMS USER_A,3\n#DIM USER_I\n", "USER_I=2\n", `FINDELEMENT(USER_A,"(",USER_I,3)`, "regular expression", true, ""},
		{"regex invalid literal range", "#DIMS USER_A,3\n", "", `FINDELEMENT(USER_A,"(",4,3)`, "regular expression", false, "ERA178:argument 3"},
		{"regex default system range", "", "", `FINDELEMENT(STR,"(")`, "regular expression", true, ""},
		{"regex default declared range", "#DIMS USER_A,3\n", "", `FINDELEMENT(USER_A,"(")`, "regular expression", true, ""},
		{"format blocked", "#DIM USER_Z\n", "USER_Z=0\n", `TOSTR(1/USER_Z,"Q")`, "numeric format", false, "ERA146"},
		{"format reached", "#DIM USER_Z\n", "USER_Z=1\n", `TOSTR(1/USER_Z,"Q")`, "numeric format", true, ""},
		{"format interval", "#DIM USER_X\n", "IF ARG\nUSER_X=1\nELSE\nUSER_X=2\nENDIF\n", `TOSTR(USER_X,"Q")`, "numeric format", true, ""},
		{"format random interval", "#DIM USER_X\n", "USER_X=RAND:10\n", `TOSTR(USER_X,"Q")`, "numeric format", true, ""},
		{"rgb random interval", "#DIM USER_X\n", "USER_X=RAND:256\n", `COLOR_FROMRGB(USER_X,256,0)`, "argument 2", true, ""},
		{"rgb interval", "#DIM USER_X\n", "IF ARG\nUSER_X=1\nELSE\nUSER_X=2\nENDIF\n", `COLOR_FROMRGB(USER_X,256,0)`, "argument 2", true, ""},
		{"getbit blocked", "#DIM USER_Z\n", "USER_Z=0\n", `GETBIT(1/USER_Z,32+32)`, "argument 2", false, "ERA146"},
		{"getbit reached", "#DIM USER_Z\n", "USER_Z=1\n", `GETBIT(1/USER_Z,32+32)`, "argument 2", true, ""},
		{"barstr blocked", "#DIM USER_Z\n", "USER_Z=0\n", `BARSTR(1,0,1/USER_Z)`, "argument 2", false, "ERA146"},
		{"barstr reached", "#DIM USER_Z\n", "USER_Z=1\n", `BARSTR(1,0,1/USER_Z)`, "argument 2", true, ""},
		{"extrema blocked", "#DIM USER_A,3\n#DIM USER_Z\n", "USER_Z=0\n", `MAXARRAY(USER_A,3,1/USER_Z)`, "below array size", false, "ERA146"},
		{"extrema reached", "#DIM USER_A,3\n#DIM USER_Z\n", "USER_Z=1\n", `MAXARRAY(USER_A,3,1/USER_Z)`, "below array size", true, ""},
		{"extrema invalid start blocked", "#DIM USER_A,3\n#DIM USER_Z\n", "USER_Z=0\n", `MAXARRAY(USER_A,4,1/USER_Z)`, "outside array range", false, "ERA146"},
		{"extrema invalid start reached", "#DIM USER_A,3\n#DIM USER_Z\n", "USER_Z=1\n", `MAXARRAY(USER_A,4,1/USER_Z)`, "outside array range", true, ""},
		{"extrema negative start blocked", "#DIM USER_A,3\n#DIM USER_Z\n", "USER_Z=0\n", `MAXARRAY(USER_A,-1,1/USER_Z)`, "cannot be negative", false, "ERA146"},
		{"extrema negative start reached", "#DIM USER_A,3\n#DIM USER_Z\n", "USER_Z=1\n", `MAXARRAY(USER_A,-1,1/USER_Z)`, "cannot be negative", true, ""},
	}
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, test := range tests {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				root := t.TempDir()
				source := "@MAIN\n" + test.declarations + test.setup + "SKIPDISP 0\nPRINTV " + test.expression + "\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\nReduceArgumentOnLoad:NO\n"), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				found := false
				firstFault := test.firstFault == ""
				firstCode, firstMessage, _ := strings.Cut(test.firstFault, ":")
				for _, diagnostic := range result.Diagnostics {
					found = found || diagnostic.Code == "ERA178" && strings.Contains(diagnostic.Message, test.message)
					firstFault = firstFault || diagnostic.Code == firstCode && strings.Contains(diagnostic.Message, firstMessage)
				}
				if !firstFault {
					t.Fatalf("missing first fault %s: %+v", test.firstFault, result.Diagnostics)
				}
				if found != test.want {
					t.Fatalf("diagnostic %q = %v, want %v: %+v", test.message, found, test.want, result.Diagnostics)
				}
			})
		}
	}
}

func TestCharacterExtremaRangeUsesKnownCharacterCount(t *testing.T) {
	bounds := []struct {
		start, end int
		failure    bool
	}{
		{0, 0, false},
		{0, 1, false},
		{1, 1, true},
		{0, 2, true},
	}
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, method := range []string{"MAXCARRAY", "MINCARRAY", "SUMCARRAY"} {
			for _, bound := range bounds {
				t.Run(fmt.Sprintf("%s/%s/%d/%d", engine, method, bound.start, bound.end), func(t *testing.T) {
					root := t.TempDir()
					if err := os.WriteFile(filepath.Join(root, "global.erh"), []byte("#DIM CHARADATA USER_CH,3\n"), 0o600); err != nil {
						t.Fatal(err)
					}
					source := fmt.Sprintf("@MAIN\n#DIM USER_R\nDELALLCHARA\nADDVOIDCHARA\nTARGET=0\nUSER_R=%s(USER_CH:0:0,%d,%d)\nRETURN\n", method, bound.start, bound.end)
					mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
					result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, AnalysisLevel: "full"})
					if err != nil {
						t.Fatal(err)
					}
					want := bound.failure
					if got := hasDiagnostic(result, "ERA156", 6); got != want {
						t.Fatalf("character range diagnostic = %v, want %v: %+v", got, want, result.Diagnostics)
					}
				})
			}
		}
	}
}

func TestGuardedMethodChecksRemainSuppressedWhenSkipped(t *testing.T) {
	for _, source := range []string{
		"@MAIN\n#DIM USER_X\nUSER_X=1\nSKIPDISP 1\nPRINTV COLOR_FROMRGB(USER_X,256,0)\nRETURN\n",
		"@MAIN\n#DIM USER_X\nUSER_X=1\nSKIPDISP 0\nPRINTV 0 && COLOR_FROMRGB(USER_X,256,0)\nRETURN\n",
		"@MAIN\n#DIM USER_X\nUSER_X=1\nSKIPDISP 0\nPRINTV 1 || COLOR_FROMRGB(USER_X,256,0)\nRETURN\n",
	} {
		result := analyzeSource(t, source, model.Config{Engine: "emuera-em", AnalysisLevel: "full"})
		for _, diagnostic := range result.Diagnostics {
			if diagnostic.Code == "ERA178" && strings.Contains(diagnostic.Message, "COLOR_FROMRGB") {
				t.Fatalf("skipped call produced a runtime diagnostic: %+v", result.Diagnostics)
			}
		}
	}
}

func TestCharacterSystemArraySizeEvidence(t *testing.T) {
	for _, test := range []struct {
		name  string
		files map[string]string
		want  bool
	}{
		{"default", nil, true},
		{"explicit", map[string]string{"VariableSize.csv": "CFLAG,200\n"}, true},
		{"disabled", map[string]string{"VariableSize.csv": "CFLAG,-1\n"}, false},
		{"ambiguous", map[string]string{"VariableSize.csv": "CFLAG,200\n", "VARIABLESIZE.CSV": "CFLAG,-1\n"}, false},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				root := t.TempDir()
				source := "@MAIN\n#DIM USER_R\nDELALLCHARA\nADDVOIDCHARA\nTARGET=0\nUSER_R=MAXCARRAY(CFLAG:0:0,1,1)\nRETURN\n@WRITE_FLAG\nDELALLCHARA\nCFLAG:0:0=7\nRETURN\n"
				if err := os.MkdirAll(filepath.Join(root, "ERB"), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(filepath.Join(root, "CSV"), 0o700); err != nil {
					t.Fatal(err)
				}
				mustWriteFile(t, filepath.Join(root, "ERB", testMainFile), []byte(source), 0o600)
				for name, contents := range test.files {
					mustWriteFile(t, filepath.Join(root, "CSV", name), []byte(contents), 0o600)
				}
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				for _, line := range []int{6, 10} {
					if got := hasDiagnostic(result, "ERA156", line); got != test.want {
						t.Errorf("line %d: character diagnostic = %v, want %v: %+v", line, got, test.want, result.Diagnostics)
					}
				}
			})
		}
	}
}

func TestCharacterExtremaRangeWithNoCharacters(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "global.erh"), []byte("#DIM CHARADATA USER_CH,3\n"), 0o600)
	source := "@MAIN\n#DIM USER_R\nDELALLCHARA\nUSER_R=MAXCARRAY(USER_CH:0:0,0,0)\nRETURN\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: "full"})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA156", 4) {
		t.Fatalf("missing character range diagnostic: %+v", result.Diagnostics)
	}
}

func TestCharacterExtremaRangeRequiresEndEvaluation(t *testing.T) {
	for _, test := range []struct {
		value int
		want  bool
	}{
		{0, false},
		{1, true},
	} {
		t.Run(fmt.Sprint(test.value), func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "global.erh"), []byte("#DIM CHARADATA USER_CH,3\n"), 0o600)
			source := fmt.Sprintf("@MAIN\n#DIM USER_R\n#DIM USER_N\nDELALLCHARA\nADDVOIDCHARA\nTARGET=0\nUSER_N=%d\nUSER_R=MAXCARRAY(USER_CH:0:0,1,1/USER_N)\nRETURN\n", test.value)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\nReduceArgumentOnLoad:NO\n"), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			if got := hasDiagnostic(result, "ERA156", 8); got != test.want {
				t.Fatalf("character range diagnostic = %v, want %v: %+v", got, test.want, result.Diagnostics)
			}
		})
	}
}

func TestReplaceEvaluationFrontier(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, test := range []struct {
			name, setup, expression string
			division, regex         bool
		}{
			{"first fails", "USER_Z=0", `REPLACE(TOSTR(1/USER_Z),"(","x")`, true, false},
			{"regex fails", "USER_Z=1", `REPLACE(TOSTR(1/USER_Z),"(","x")`, false, true},
			{"replacement fails", "USER_Z=0", `REPLACE("abc","a",TOSTR(1/USER_Z))`, true, false},
			{"constant first regex fails", "USER_Z=0", `REPLACE(TOSTR(1),"(","x")+TOSTR(1/USER_Z)`, false, true},
		} {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				source := "@MAIN\n#DIM USER_Z\n" + test.setup + "\nSKIPDISP 0\nPRINTS " + test.expression + "\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: engine, AnalysisLevel: "full"})
				var division, regex bool
				for _, diagnostic := range result.Diagnostics {
					division = division || diagnostic.Code == "ERA146"
					regex = regex || diagnostic.Code == "ERA178" && strings.Contains(diagnostic.Message, "regular expression")
				}
				if division != test.division || regex != test.regex {
					t.Fatalf("division=%v regex=%v: %+v", division, regex, result.Diagnostics)
				}
			})
		}
	}
}

func TestReplaceLiteralModeRejectsEmptyNeedle(t *testing.T) {
	for _, test := range []struct {
		expression string
		want       bool
	}{
		{`REPLACE("abc","","x",2)`, true},
		{`REPLACE("abc","","x",4294967298)`, true},
		{`REPLACE("abc","a","x",2)`, false},
		{`REPLACE("abc","","x")`, false},
	} {
		source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nSKIPDISP 0\nPRINTS " + test.expression + "\nIF USER_Z==0\nPRINTL follow up\nENDIF\nRETURN\n"
		result := analyzeSource(t, source, model.Config{Engine: "emuera-em", AnalysisLevel: "full"})
		found := false
		for _, diagnostic := range result.Diagnostics {
			found = found || diagnostic.Code == "ERA178" && strings.Contains(diagnostic.Message, "cannot be empty")
			if test.want && diagnostic.Code == "ERA200" && diagnostic.Line == 6 {
				t.Fatalf("failed REPLACE retained a continuation fact: %+v", result.Diagnostics)
			}
		}
		if found != test.want {
			t.Fatalf("%s: empty-needle diagnostic=%v: %+v", test.expression, found, result.Diagnostics)
		}
	}
}

func TestGuardedMethodOperandMutationOrder(t *testing.T) {
	for _, expression := range []string{
		`GETBIT(USER_X,64),"++"`,
		`GETBIT(USER_X,64),"--"`,
		`GETBIT(USER_X,64),++USER_Y`,
		`GETBIT(++USER_X,64)`,
		`GETBIT(USER_X++,64)`,
	} {
		t.Run(expression, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_X\n#DIM USER_Y\nUSER_X=1\nSKIPDISP 0\nPRINTV " + expression + "\nRETURN\n"
			result := analyzeSource(t, source, model.Config{Engine: "emuera-em", AnalysisLevel: "full"})
			found := false
			for _, diagnostic := range result.Diagnostics {
				found = found || diagnostic.Code == "ERA178" && strings.Contains(diagnostic.Message, "GETBIT")
			}
			if !found {
				t.Fatalf("GETBIT error missing: %+v", result.Diagnostics)
			}
		})
	}
}

func TestArraySearchIndexedSelectorPrecedesMethodErrors(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, method := range []string{"FINDELEMENT", "FINDLASTELEMENT"} {
			for _, test := range []struct {
				name, selector, pattern, end, expected string
				div, diagnostic                        bool
			}{
				{"failing selector", "1/USER_Z", "(", "3", "regular expression", true, false},
				{"valid selector", "1/(USER_Z+1)", "(", "3", "regular expression", false, true},
				{"invalid literal", "999", "(", "3", "regular expression", false, false},
				{"range after selector", "1/USER_Z", "(", "-1", "cannot be negative", true, false},
			} {
				t.Run(engine+"/"+method+"/"+test.name, func(t *testing.T) {
					source := "@MAIN\n#DIMS USER_A,3\n#DIM USER_Z\nUSER_Z=0\nSKIPDISP 0\nPRINTV " + method + `(USER_A:(` + test.selector + `),"` + test.pattern + `",0,` + test.end + ")\nRETURN\n"
					result := analyzeSource(t, source, model.Config{Engine: engine, AnalysisLevel: "full"})
					var division, diagnostic, invalidIndex bool
					for _, item := range result.Diagnostics {
						division = division || item.Code == "ERA146"
						diagnostic = diagnostic || item.Code == "ERA178" && strings.Contains(item.Message, test.expected)
						invalidIndex = invalidIndex || item.Code == "ERA138"
					}
					if division != test.div || diagnostic != test.diagnostic || test.name == "invalid literal" && !invalidIndex {
						t.Fatalf("division=%v later=%v invalidIndex=%v: %+v", division, diagnostic, invalidIndex, result.Diagnostics)
					}
				})
			}
		}
	}
}

func TestSafeNumericFormatCompletesBeforeLaterDivision(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, test := range []struct {
			format string
			want   bool
		}{
			{"D2", true},
			{"X", true},
			{"Q", false},
		} {
			t.Run(engine+"/"+test.format, func(t *testing.T) {
				source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nSKIPDISP 0\nPRINTS TOSTR(7,\"" + test.format + "\")+TOSTR(1/USER_Z)\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: engine, AnalysisLevel: "full"})
				var found bool
				for _, item := range result.Diagnostics {
					found = found || item.Code == "ERA146"
				}
				if found != test.want {
					t.Fatalf("later division=%v: %+v", found, result.Diagnostics)
				}
			})
		}
	}
}
