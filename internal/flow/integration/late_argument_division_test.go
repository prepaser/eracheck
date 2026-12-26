package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"

	"path/filepath"
	"testing"
)

func analyzeLateArgumentFixture(t *testing.T, source []byte) flowreport.Result {
	t.Helper()
	result := analyzeMain(t, source, 0o600, model.Config{Engine: testEngineEM, Proofs: true})
	return result
}

func TestResourceMethodsCheckEvaluatedLateArguments(t *testing.T) {
	tests := []struct {
		name, declaration, present, call string
	}{
		{name: "map set", present: `MAP_CREATE "m"`, call: `USER_N = MAP_SET("m", "k", TOSTR(1 / USER_Z))`},
		{name: "map from xml", present: `MAP_CREATE "m"`, call: `USER_N = MAP_FROMXML("m", TOSTR(1 / USER_Z))`},
		{name: "xml set", declaration: "#DIMS USER_XML\n", present: `USER_XML '= "<x/>"`, call: `USER_N = XML_SET(USER_XML, "/x", TOSTR(1 / USER_Z))`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := analyzeLateArgumentFixture(t, []byte("@MAIN\n#DIM USER_N\n#DIM USER_Z\n"+test.declaration+"USER_Z = 0\n"+test.present+"\n"+test.call+"\nRETURN\n"))
			assertNoUnexpectedErrors(t, result, "ERA146")
			if hasAnyDiagnostic(result, "ERA042") {
				t.Fatalf("declaration was ignored: %+v", result.Diagnostics)
			}
			line := 6
			if test.name == "xml set" {
				line = 7
			}
			if !hasDiagnostic(result, "ERA146", line) {
				t.Fatalf("late zero divisor was missed: %+v", result.Diagnostics)
			}
		})
	}
}

func TestResourceMethodsSkipUnevaluatedLateArguments(t *testing.T) {
	tests := []string{
		`USER_N = MAP_SET("m", "k", TOSTR(1 / USER_Z))`,
		`USER_N = MAP_FROMXML("m", TOSTR(1 / USER_Z))`,
		`USER_N = XML_SET(1, "/x", TOSTR(1 / USER_Z))`,
	}
	for _, call := range tests {
		t.Run(call, func(t *testing.T) {
			result := analyzeLateArgumentFixture(t, []byte("@MAIN\n#DIM USER_N\n#DIM USER_Z\nUSER_Z = 0\n"+call+"\nRETURN\n"))
			assertNoUnexpectedErrors(t, result)
			if hasDiagnostic(result, "ERA146", 5) {
				t.Fatalf("unevaluated zero divisor was reported: %+v", result.Diagnostics)
			}
		})
	}
}

func TestResourceMethodsReportLiteralLoadReductionFailures(t *testing.T) {
	for _, call := range []string{
		`USER_N = MAP_SET("missing", "k", TOSTR(1 / 0))`,
		`USER_N = MAP_SET("missing", "k", TOSTR(1 / (2 - 2)))`,
		`USER_N = MAP_FROMXML("missing", TOSTR(1 / 0))`,
	} {
		t.Run(call, func(t *testing.T) {
			result := analyzeLateArgumentFixture(t, []byte("@MAIN\n#DIM USER_N\n"+call+"\nRETURN\n"))
			assertNoUnexpectedErrors(t, result, "ERA146")
			if !hasDiagnostic(result, "ERA146", 3) {
				t.Fatalf("literal load-time zero divisor was missed: %+v", result.Diagnostics)
			}
		})
	}
	result := analyzeLateArgumentFixture(t, []byte("@MAIN\n#DIM USER_N\n#DIMS XML\nXML '= \"<x/>\"\nUSER_N = XML_SET(XML, \"/x\", TOSTR(1 / 0))\nRETURN\n"))
	assertNoUnexpectedErrors(t, result, "ERA146")
	if !hasDiagnostic(result, "ERA146", 5) {
		t.Fatalf("literal XML load-time zero divisor was missed: %+v", result.Diagnostics)
	}
}

func TestDataTableCellGetChecksPresentLateArgument(t *testing.T) {
	result := analyzeLateArgumentFixture(t, []byte("@MAIN\n#DIM USER_N\n#DIM USER_Z\nUSER_Z = 0\nDT_CREATE \"table\"\nUSER_N = DT_CELL_GET(\"table\", 0, \"id\", ABS(1 / USER_Z))\nRETURN\n"))
	assertNoUnexpectedErrors(t, result, "ERA146")
	if !hasDiagnostic(result, "ERA146", 6) {
		t.Fatalf("present datatable late zero divisor was missed: %+v", result.Diagnostics)
	}
	result = analyzeLateArgumentFixture(t, []byte("@MAIN\n#DIM USER_N\n#DIM USER_Z\nUSER_Z = 0\nUSER_N = DT_CELL_GET(\"missing\", 0, \"id\", ABS(1 / USER_Z))\nRETURN\n"))
	assertNoUnexpectedErrors(t, result, "ERA146")
	if hasDiagnostic(result, "ERA146", 5) {
		t.Fatalf("absent datatable evaluated a late argument: %+v", result.Diagnostics)
	}
}

func TestLoadReductionChecksDeadArgumentsOnlyForYes(t *testing.T) {
	for _, test := range []struct {
		name, call string
	}{
		{name: "xml set", call: `XML_SET 1, "/x", TOSTR(1/0)`},
		{name: "printv graphics", call: `PRINTV GCREATE(0, ABS(1/0), 1)`},
		{name: "assignment graphics", call: `USER_N = GCREATE(0, ABS(1/0), 1)`},
	} {
		for _, mode := range []struct {
			name string
			want bool
		}{
			{name: "NO", want: false},
			{name: "ONCE", want: false},
			{name: "YES", want: true},
		} {
			t.Run(test.name+"/"+mode.name, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("ロード時に引数を解析する:"+mode.name+"\n"), 0o600)
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\n#DIM USER_N\nIF 0\n"+test.call+"\nENDIF\nRETURN\n"), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, World: "closed"})
				if err != nil {
					t.Fatal(err)
				}
				assertNoUnexpectedErrors(t, result, "ERA146")
				got := hasDiagnostic(result, "ERA146", 4)
				if got != mode.want {
					t.Fatalf("dead load-time division = %v, want %v: %+v", got, mode.want, result.Diagnostics)
				}
			})
		}
	}
}

func TestLoadReductionDoesNotDuplicateReachableDivision(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("ロード時に引数を解析する:YES\n"), 0o600)
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\nXML_SET 1, \"/x\", TOSTR(1/0)\nRETURN\n"), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, World: "closed"})
	if err != nil {
		t.Fatal(err)
	}
	if got := countDiagnostics(result.Diagnostics, "ERA146"); got != 1 {
		t.Fatalf("reachable load-time division diagnostics = %d, want 1: %+v", got, result.Diagnostics)
	}
}

func TestLoadReductionSurvivesStaticConditionalFiltering(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("ロード時に引数を解析する:YES\nIgnore case:MAYBE\n"), 0o600)
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\n#DIM USER_N\nIF 0\nUSER_N = GCREATE(0, ABS(1/0), 1)\nENDIF\nRETURN\n"), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, World: "closed"})
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result, "ERA146")
	if !hasDiagnostic(result, "ERA146", 4) {
		t.Fatalf("static YES load-time division was missed: %+v", result.Diagnostics)
	}
}

func TestLoadReductionDoesNotParseRawPrintText(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("ロード時に引数を解析する:YES\n"), 0o600)
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\nIF 0\nPRINTL 1/0\nENDIF\nRETURN\n"), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, World: "closed"})
	if err != nil {
		t.Fatal(err)
	}
	if hasDiagnostic(result, "ERA146", 3) {
		t.Fatalf("raw PRINTL text was treated as a load-time expression: %+v", result.Diagnostics)
	}
}

func TestLoadReductionDoesNotTreatMutableDivisorsAsLiterals(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("ロード時に引数を解析する:YES\n"), 0o600)
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\n#DIM USER_Z\nUSER_Z = 0\nIF 0\nN = GCREATE(0, ABS(1/USER_Z), 1)\nENDIF\nRETURN\n"), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, World: "closed"})
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	if hasDiagnostic(result, "ERA146", 5) {
		t.Fatalf("mutable divisor was treated as a literal load-time fault: %+v", result.Diagnostics)
	}
}

func TestResourceReadsFollowEarlierArguments(t *testing.T) {
	const doc = "XML_RELEASE 1\nXML_DOCUMENT 1, \"<r/>\""
	for _, tc := range []struct {
		setup, method, args string
		fault               bool
	}{
		{doc, "XML_ADDNODE", `1, "/r", TOSTR(1/USER_Z), XML_RELEASE(1), 0`, false},
		{doc, "XML_ADDNODE", `1, "/r", TOSTR(1/USER_Z), XML_RELEASE(2), 0`, true},
		{doc, "XML_ADDNODE_BYNAME", `"1", "/missing", TOSTR(1/USER_Z), 0`, false},
		{doc, "XML_ADDNODE", `1, TOSTR(1/USER_Z), "<x/>", 0`, true},
		{"USER_XML '= \"<r/>\"", "XML_ADDATTRIBUTE", `USER_XML, "/r", TOSTR(1/USER_Z), "v", 0, USER_Z++`, false},
		{"USER_XML '= \"<r/>\"", "XML_ADDATTRIBUTE", `USER_XML, "/r", "x" + TOSTR(1/USER_Z), "v", 0, USER_OTHER++`, true},
		{"USER_XML '= \"<r a='v'/>\"", "XML_REMOVEATTRIBUTE", `USER_XML, "/r/@a", ABS(1/USER_Z)`, true},
		{"USER_Z=1\nDT_CREATE \"t\"", "DT_CELL_GET", `"t",1/USER_Z,"id",--USER_Z`, true},
		{"USER_Z=1\nDT_RELEASE \"t\"", "DT_CELL_GET", `"t",1/USER_Z,"id",--USER_Z`, false},
	} {
		call := tc.method + "(" + tc.args + ")"
		forms := []string{tc.method + " " + tc.args, "USER_N = " + call, "PRINTV " + call}
		if tc.method == "XML_ADDNODE" {
			forms = append(forms, "PRINTV ABS("+call+")")
		}
		for _, stmt := range forms {
			src := "@MAIN\n#DIM USER_N\n#DIM USER_Z\n#DIM USER_OTHER\n#DIMS USER_XML\nUSER_Z=0\nUSER_OTHER=0\n" + tc.setup + "\n" + stmt + "\nRETURN\n"
			r := analyzeLateArgumentFixture(t, []byte(src))
			assertNoUnexpectedErrors(t, r, "ERA146")
			if hasAnyDiagnostic(r, "ERA146") != tc.fault {
				t.Errorf("%s after %s: %+v", stmt, tc.setup, r.Diagnostics)
			}
		}
	}
}
