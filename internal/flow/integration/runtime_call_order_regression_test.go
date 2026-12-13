package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"path/filepath"
	"strings"
	"testing"
)

func TestRuntimeCallArgumentOrderThroughAnalyze(t *testing.T) {
	for _, test := range []struct {
		name, setup, expression string
		fault                   bool
	}{
		{"xml-safe", "#DIMS XML\nXML '= \"<x/>\"\n", `XML_SET(XML, "/x", TOSTR(1 / USER_Z), VARSETEX("USER_Z", 1))`, false},
		{"xml-fault", "#DIMS XML\nXML '= \"<x/>\"\n", `XML_SET(XML, "/x", TOSTR(VARSETEX("USER_Z", 1)), ABS(1 / USER_Z))`, true},
		{"datatable-flag", "DT_CREATE \"t\"\n", `DT_CELL_GET("t", VARSETEX("USER_Z", 1), "id", ABS(1 / USER_Z))`, true},
		{"setter-start", "", `VARSETEX("USER_Z", VARSETEX("USER_Z", 1), 0, ABS(1 / USER_Z))`, true},
		{"setter-value", "", `VARSETEX("USER_Z", ABS(1 / USER_Z), 0, VARSETEX("USER_Z", 1))`, false},
		{"setter-known-target", "USER_NAME '= \"USER_Z\"\n", `VARSETEX(USER_NAME, ABS(1 / USER_Z))`, true},
		{"graphics-absent", "GDISPOSE 0\n", `GCREATE(0, ABS(1 / USER_Z), 1)`, true},
		{"graphics-create-invalid-width", "GDISPOSE 0\n", `GCREATE(0, 2147483648, ABS(1 / USER_Z))`, false},
		{"graphics-present", "GCREATE 0, 1, 1\n", `GFILLRECTANGLE(0, 0, 0, ABS(1 / USER_Z), 1)`, true},
		{"graphics-color-invalid", "GCREATE 0, 1, 1\n", `GSETCOLOR(0, -1, 0, ABS(1 / USER_Z))`, false},
		{"graphics-point-invalid", "GCREATE 0, 1, 1\n", `GSETCOLOR(0, 0, 2147483648, ABS(1 / USER_Z))`, false},
		{"graphics-cbg-point-invalid", "GCREATE 0, 1, 1\n", `CBGSETG(0, 2147483648, ABS(1 / USER_Z), 1)`, false},
		{"graphics-clear-color-invalid", "GCREATE 0, 1, 1\n", `GCLEAR(0, -1, ABS(1 / USER_Z), 0, 1, 1)`, false},
		{"graphics-rectangle-point-invalid", "GCREATE 0, 1, 1\n", `GFILLRECTANGLE(0, 2147483648, 0, 1, ABS(1 / USER_Z))`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "globals.erh"), []byte("#DIMS USER_NAME\n"), 0o600)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\n#DIM USER_N\n#DIM USER_Z\n"+test.setup+"USER_Z = 0\nUSER_N = "+test.expression+"\nRETURN\n"), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(test.name, "invalid") {
				assertNoUnexpectedErrors(t, result, "ERA146", "ERA178")
			} else {
				assertNoUnexpectedErrors(t, result, "ERA146")
			}
			got := false
			for _, diagnostic := range result.Diagnostics {
				got = got || diagnostic.Code == "ERA146"
			}
			if got != test.fault {
				t.Fatalf("ERA146 = %v, want %v: %#v", got, test.fault, result.Diagnostics)
			}
		})
	}
}

func TestCommandArgumentOrderThroughAnalyze(t *testing.T) {
	tests := []struct {
		name, source string
	}{
		{
			name: "varset-end-before-start-and-value",
			source: `@MAIN
#DIM USER_X
#DIM USER_A, 1
USER_X = 0
VARSET USER_A, 0, ++USER_X, 1 / USER_X
RETURN
`,
		},
		{
			name: "setbit-value-before-target",
			source: `@MAIN
#DIM USER_X
#DIM USER_A, 2
USER_X = 0
SETBIT USER_A:VARSETEX("USER_X", 1), 1 / USER_X
RETURN
`,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(test.source), 0o600)
			for _, level := range []string{"medium", "heavy", "full"} {
				result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, AnalysisLevel: level})
				if err != nil {
					t.Fatal(err)
				}
				if !hasDiagnostic(result, "ERA146", 5) {
					t.Fatalf("%s missed native-order division: %+v", level, result.Diagnostics)
				}
			}
		})
	}
}

func TestMethodLoadReductionThroughAnalyze(t *testing.T) {
	for _, source := range []string{
		`XML_SET 1, "/x", TOSTR(1 / 0)`,
		`USER_N = MAP_SET("missing", "k", TOSTR(RAND(1 / 0)))`,
		`USER_N = MAP_SET("missing", "k", TOSTR(RAND:(1 / 0)))`,
		`USER_N = MAP_SET("missing", "k", TOSTR(GCREATE(1 / 0, 1, 1)))`,
		`USER_N = MAP_SET("missing", "k", TOSTR(1 / TOINT("0")))`,
		`USER_N = MAP_SET("missing", "k", TOSTR(1 / SIGN(0)))`,
		`USER_N = MAP_SET("missing", "k", REPLACE("x", "x", "y", 1 / 0))`,
		`USER_N = MAP_SET("missing", "k", STRFORM(TOSTR(1 / 0)))`,
	} {
		t.Run(source, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\n#DIM USER_N\n"+source+"\nRETURN\n"), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
			if err != nil {
				t.Fatal(err)
			}
			assertNoUnexpectedErrors(t, result, "ERA146")
			if !hasDiagnostic(result, "ERA146", 3) {
				t.Fatalf("load reduction fault omitted: %#v", result.Diagnostics)
			}
		})
	}
}
