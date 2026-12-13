package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestConditionalArgumentsDoNotPreserveStaleValues(t *testing.T) {
	for _, test := range []struct {
		name, setup, command, expression string
	}{
		{"map-count", "MAP_CREATE \"m\"\n", `MAP_GETKEYS "m", MUTATE()`, `OUT '= MAP_GETKEYS("m", MUTATE())`},
		{"method-default", "", `GETMETH "MISSING", MUTATE()`, `N = GETMETH("MISSING", MUTATE())`},
		{"method-string-default", "", `GETMETHS "MISSING", MUTATES()`, `OUT '= GETMETHS("MISSING", MUTATES())`},
		{"method-actual", "", `GETMETH "F", MUTATE(), MUTATE()`, `N = GETMETH("F", MUTATE(), MUTATE())`},
		{"xml-get", "XML_DOCUMENT 1, \"<r><c/></r>\"\n", `XML_GET 1, MUTATES()`, `N = XML_GET(1, MUTATES())`},
		{"xml-set", "XML_DOCUMENT 1, \"<r><c/></r>\"\n", `XML_SET 1, MUTATES(), "x"`, `N = XML_SET(1, MUTATES(), "x")`},
		{"xml-add", "XML_DOCUMENT 1, \"<r><c/></r>\"\n", `XML_ADDNODE 1, MUTATES(), "<c/>"`, `N = XML_ADDNODE(1, MUTATES(), "<c/>")`},
		{"xml-remove", "XML_DOCUMENT 1, \"<r><c/></r>\"\n", `XML_REMOVENODE 1, MUTATES()`, `N = XML_REMOVENODE(1, MUTATES())`},
		{"xml-replace", "XML_DOCUMENT 1, \"<r><c/></r>\"\n", `XML_REPLACE 1, MUTATES(), "<d/>"`, `N = XML_REPLACE(1, MUTATES(), "<d/>")`},
		{"graphics-rectangle", "GCREATE 1, 1, 1\n", `GDRAWG 1, 1, MUTATE(), 0, 1, 1, 0, 0, 1, 1`, `N = GDRAWG(1, 1, MUTATE(), 0, 1, 1, 0, 0, 1, 1)`},
	} {
		for _, call := range []string{test.command, test.expression} {
			t.Run(test.name+"/"+call, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "globals.erh"), []byte("#DIM VALUE\n"), 0o600)
				call = strings.ReplaceAll(call, "N = ", "USER_N = ")
				source := "@MAIN\n#DIM USER_N\n#DIMS OUT\nVALUE = 0\n" + test.setup + call + "\nIF VALUE == 1\nPRINTL live\nENDIF\nRETURN\n" +
					"@MUTATE\n#FUNCTION\nVALUE = 1\nRETURNF 0\n@MUTATES\n#FUNCTIONS\nVALUE = 1\nRETURNF \"/r/c\"\n@F(ARG)\n#FUNCTION\nRETURNF ARG\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
				if err != nil {
					t.Fatal(err)
				}
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Severity == "error" || diagnostic.Code == "ERA200" && strings.HasPrefix(diagnostic.Message, "condition is provably false") {
						t.Fatalf("conditional argument retained stale state: %+v", result.Diagnostics)
					}
				}
			})
		}
	}
}

func TestDynamicMethodTargetEffectsInvalidateState(t *testing.T) {
	for _, call := range []string{
		`GETMETH "F", 0`,
		`USER_N = GETMETH("F", 0)`,
		`USER_S '= GETMETHS("F", "")`,
	} {
		directive, result := "#FUNCTION", "0"
		if strings.Contains(call, "GETMETHS") {
			directive, result = "#FUNCTIONS", `"ok"`
		}
		for _, level := range []string{"medium", "heavy", "full"} {
			t.Run(call+"/"+level, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, testGlobalFile), []byte("#DIM VALUE\n"), 0o600)
				source := "@MAIN\n#DIM USER_N\n#DIMS USER_S\nVALUE = 0\n" + call + "\nIF VALUE == 1\nPRINTL live\nENDIF\nRETURN\n" +
					"@F\n" + directive + "\nVALUE = 1\nRETURNF " + result + "\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, AnalysisLevel: level})
				if err != nil {
					t.Fatal(err)
				}
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Severity == "error" || diagnostic.Code == "ERA200" && diagnostic.Line == 6 && strings.HasPrefix(diagnostic.Message, "condition is provably false") {
						t.Fatalf("dynamic target effects were discarded: %+v", result.Diagnostics)
					}
				}
			})
		}
	}
}

func TestDynamicMethodBuiltinNameEvaluatesDefault(t *testing.T) {
	for _, call := range []string{
		`USER_N = GETMETH("ABS", MUTATE())`,
		`USER_S '= GETMETHS("TOSTR", MUTATES())`,
	} {
		t.Run(call, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, testGlobalFile), []byte("#DIM VALUE\n"), 0o600)
			source := "@MAIN\n#DIM USER_N\n#DIMS USER_S\nVALUE = 0\n" + call + "\nIF VALUE == 1\nPRINTL live\nENDIF\nRETURN\n" +
				"@MUTATE\n#FUNCTION\nVALUE = 1\nRETURNF 0\n@MUTATES\n#FUNCTIONS\nVALUE = 1\nRETURNF \"ok\"\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
			if err != nil {
				t.Fatal(err)
			}
			assertNoUnexpectedErrors(t, result)
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA200" && diagnostic.Line == 6 && strings.HasPrefix(diagnostic.Message, "condition is provably false") {
					t.Fatalf("builtin name skipped dynamic default: %+v", result.Diagnostics)
				}
			}
			control := analyzeConditionalArgumentControl(t, strings.Replace(source, call, "VALUE = 0", 1))
			assertNoUnexpectedErrors(t, control)
			if !slices.ContainsFunc(control.Diagnostics, func(diagnostic Diagnostic) bool {
				return diagnostic.Code == "ERA200" && diagnostic.Line == 6 && strings.HasPrefix(diagnostic.Message, "condition is provably false")
			}) {
				t.Fatalf("unmodified default control was not detected: %+v", control.Diagnostics)
			}
		})
	}
}

func TestSkippedConditionalArgumentsDoNotApplyCallbackPosts(t *testing.T) {
	for _, call := range []string{
		`MAP_GETKEYS "missing", MUTATE()`,
		`GETMETH "F", MUTATE()`,
		`XML_GET 999, MUTATES()`,
	} {
		t.Run(call, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "globals.erh"), []byte("#DIM VALUE\n"), 0o600)
			source := "@MAIN\nVALUE = 0\n" + call + "\nIF VALUE == 1\nPRINTL skipped\nENDIF\nRETURN\n" +
				"@MUTATE\n#FUNCTION\nVALUE = 1\nRETURNF 0\n@MUTATES\n#FUNCTIONS\nVALUE = 1\nRETURNF \"/r\"\n@F\n#FUNCTION\nRETURNF 0\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
			if err != nil {
				t.Fatal(err)
			}
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA200" && strings.HasPrefix(diagnostic.Message, "condition is provably true") {
					t.Fatalf("skipped callback applied a post-state: %+v", result.Diagnostics)
				}
			}
		})
	}
}

func TestConditionalArgumentGuardsSeeEarlierNativeEffects(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "globals.erh"), []byte("#DIM VALUE\n"), 0o600)
	source := `@MAIN
#DIM USER_N
VALUE = 0
XML_DOCUMENT 1, "<r/>"
USER_N = XML_RELEASE(1) + XML_GET(1, MUTATES())
IF VALUE == 1
PRINTL callback ran
ENDIF
RETURN
@MUTATES
#FUNCTIONS
VALUE = 1
RETURNF "/r"
`
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" && diagnostic.Line == 6 && strings.HasPrefix(diagnostic.Message, "condition is provably true") {
			t.Fatalf("earlier XML release did not guard later callback: %+v", result.Diagnostics)
		}
	}
	control := analyzeConditionalArgumentControl(t, strings.Replace(source, `USER_N = XML_RELEASE(1) + XML_GET(1, MUTATES())`, `VALUE = 1`, 1))
	assertNoUnexpectedErrors(t, control)
	if !slices.ContainsFunc(control.Diagnostics, func(diagnostic Diagnostic) bool {
		return diagnostic.Code == "ERA200" && diagnostic.Line == 6 && strings.HasPrefix(diagnostic.Message, "condition is provably true")
	}) {
		t.Fatalf("direct callback-effect control was not detected: %+v", control.Diagnostics)
	}
}

func TestConditionalArgumentGuardsFollowNativeArgumentOrder(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "globals.erh"), []byte("#DIM VALUE\n"), 0o600)
	source := `@MAIN
#DIM USER_N
VALUE = 0
XML_DOCUMENT 1, "<r/>"
USER_N = XML_ADDNODE(1, MUTATES(), "<x/>", DROP())
IF VALUE == 1
PRINTL callback ran
ENDIF
RETURN
@DROP
#FUNCTION
XML_RELEASE 1
RETURNF 0
@MUTATES
#FUNCTIONS
VALUE = 1
RETURNF "/r"
`
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" && diagnostic.Line == 6 && strings.HasPrefix(diagnostic.Message, "condition is provably true") {
			t.Fatalf("native argument order was not respected: %+v", result.Diagnostics)
		}
	}
	control := analyzeConditionalArgumentControl(t, strings.Replace(source, `USER_N = XML_ADDNODE(1, MUTATES(), "<x/>", DROP())`, `VALUE = 1`, 1))
	assertNoUnexpectedErrors(t, control)
	if !slices.ContainsFunc(control.Diagnostics, func(diagnostic Diagnostic) bool {
		return diagnostic.Code == "ERA200" && diagnostic.Line == 6 && strings.HasPrefix(diagnostic.Message, "condition is provably true")
	}) {
		t.Fatalf("direct callback-effect control was not detected: %+v", control.Diagnostics)
	}
}

func TestNestedResourceMethodsPreserveResult(t *testing.T) {
	root := t.TempDir()
	source := `@MAIN
#DIM USER_N
MAP_CREATE "m"
RESULT = 7
USER_N = MAP_RELEASE("m")
IF RESULT == 7
PRINTL preserved
ENDIF
RETURN
`
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	if !slices.ContainsFunc(result.Diagnostics, func(diagnostic Diagnostic) bool {
		return diagnostic.Code == "ERA200" && diagnostic.Line == 6 && strings.HasPrefix(diagnostic.Message, "condition is provably true")
	}) {
		t.Fatalf("nested resource method did not preserve RESULT: %+v", result.Diagnostics)
	}
}

func analyzeConditionalArgumentControl(t *testing.T, source string) Result {
	t.Helper()
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testGlobalFile), []byte("#DIM VALUE\n"), 0o600)
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	return result
}
