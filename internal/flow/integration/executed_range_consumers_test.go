package integration

import (
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"

	"path/filepath"
	"strings"
	"testing"
)

func TestExecutedRangeCertifiesScalarAssignmentReads(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM DYNAMIC USER_I\n#DIM VALUES, 3\n#DIM VALUE\nFOR USER_I, 0, 4\nVALUE = VALUES:USER_I\nNEXT\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o644)
	result, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	if countDiagnostics(result.Diagnostics, "ERA164") != 1 || !hasDiagnostic(result, "ERA164", 6) {
		t.Fatalf("diagnostics = %+v", result.Diagnostics)
	}
}

func TestExecutedRangeCertifiesStringAndValueOutputReads(t *testing.T) {
	for _, command := range []string{"PRINTSL", "PRINTV"} {
		t.Run(command, func(t *testing.T) {
			root := t.TempDir()
			declaration := "#DIM VALUES, 3"
			if command == "PRINTSL" {
				declaration = "#DIMS VALUES, 3"
			}
			source := "@MAIN\n#DIM DYNAMIC USER_I\n" + declaration + "\nFOR USER_I, 0, 4\n" + command + " VALUES:USER_I\nNEXT\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o644)
			result, err := Analyze(root)
			if err != nil {
				t.Fatal(err)
			}
			assertNoUnexpectedErrors(t, result)
			if countDiagnostics(result.Diagnostics, "ERA164") != 1 || !hasDiagnostic(result, "ERA164", 5) {
				t.Fatalf("diagnostics = %+v", result.Diagnostics)
			}
		})
	}
}

func TestExecutedRangeDoesNotTreatRawPrintAsArrayRead(t *testing.T) {
	for _, command := range []string{"PRINT", "PRINTL"} {
		t.Run(command, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM VALUES, 3\nFOR I, 0, 4\n" + command + " VALUES:I\nNEXT\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o644)
			result, err := Analyze(root)
			if err != nil {
				t.Fatal(err)
			}
			if countDiagnostics(result.Diagnostics, "ERA164") != 0 {
				t.Fatalf("diagnostics = %+v", result.Diagnostics)
			}
		})
	}
}

func countDiagnostics(diagnostics []flowreport.Diagnostic, code string) int {
	count := 0
	for _, diagnostic := range diagnostics {
		if diagnostic.Code == code {
			count++
		}
	}
	return count
}

func TestExecutedRangeGeneralReadBoundaries(t *testing.T) {
	for _, test := range []struct {
		name, declaration, statement string
		count                        int
	}{
		{"prefix literal", "#DIM VALUE", "PRINTV 42, VALUES:USER_I", 1},
		{"prefix unknown array", "#DIM VALUE", "PRINTV VALUES:99, VALUES:USER_I", 0},
		{"sibling unknown array", "#DIM VALUE\n#DIM OTHER,1", "VALUE = OTHER:99 + VALUES:USER_I", 0},
		{"suffix unknown array", "#DIM VALUE\n#DIM OTHER,1", "VALUE = VALUES:USER_I + OTHER:99", 0},
		{"suffix output array", "#DIM VALUE\n#DIM OTHER,1", "PRINTV VALUES:USER_I, OTHER:99", 0},
		{"suffix division", "#DIM VALUE", "VALUE = VALUES:USER_I + 1 / 0", 0},
		{"assignment failure", "#DIM VALUE", "VALUES:USER_I = 1 / 0", 0},
		{"assignment other failure", "#DIM VALUE\n#DIM OTHER,1", "VALUES:USER_I = OTHER:99", 0},
		{"assignment valid", "#DIM VALUE", "VALUES:USER_I = 1", 1},
		{"prefix division", "#DIM VALUE", "PRINTV 1 / 0, VALUES:USER_I", 0},
		{"prefix call", "#DIM VALUE", "PRINTV UNKNOWN(), VALUES:USER_I", 0},
		{"ref destination", "#DIM REF VALUE,0", "VALUE = VALUES:USER_I", 0},
		{"const destination", "#DIM CONST VALUE = 0", "VALUE = VALUES:USER_I", 0},
		{"duplicate destination", "#DIM VALUE\n#DIM VALUE", "VALUE = VALUES:USER_I", 0},
		{"unknown destination", "#DIM USER_N", "USER_N = VARSETEX(ARGS,VALUES:USER_I)", 0},
		{"counter destination", "#DIM VALUE", "USER_I = VALUES:USER_I", 0},
		{"adjacent valid", "#DIM VALUE", "VALUE = VALUES:(USER_I < 3 ? USER_I # 0)", 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM DYNAMIC USER_I\n#DIM VALUES, 3\n" + test.declaration + "\nFOR USER_I,0,4\n" + test.statement + "\nNEXT\n"
			if test.name == "prefix call" {
				source += "RETURN\n@UNKNOWN\n#FUNCTION\nRETURNF 1/RAND:2\n"
			}
			if test.name == "ref destination" {
				source = "@MAIN\n#DIM USER_ACTUAL,1\nCALL WORK,USER_ACTUAL\nRETURN\n@WORK(VALUE)\n" + test.declaration + "\n#DIM DYNAMIC USER_I\n#DIM VALUES,3\nFOR USER_I,0,4\n" + test.statement + "\nNEXT\nRETURN\n"
			}
			if test.name == "unknown destination" {
				source = strings.Replace(source, "@MAIN\n", "@MAIN(ARGS)\n", 1)
			}
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o644)
			result, err := Analyze(root)
			if err != nil {
				t.Fatal(err)
			}
			expected := ""
			switch test.name {
			case "prefix unknown array", "sibling unknown array", "suffix unknown array", "suffix output array", "assignment other failure":
				expected = "ERA138"
			case "suffix division", "assignment failure", "prefix division":
				expected = "ERA146"
			case "const destination":
				expected = "ERA134"
			case "duplicate destination":
				expected = "ERA130"
			}
			assertNoUnexpectedErrors(t, result, expected)
			if expected != "" && !hasAnyDiagnostic(result, expected) {
				t.Fatalf("%s control was not diagnosed: %+v", expected, result.Diagnostics)
			}
			if got := countDiagnostics(result.Diagnostics, "ERA164"); got != test.count {
				t.Fatalf("got %d, want %d: %+v", got, test.count, result.Diagnostics)
			}
			line := strings.Count(source[:strings.Index(source, test.statement)], "\n") + 1
			if test.count != 0 && !hasDiagnostic(result, "ERA164", line) {
				t.Fatalf("range diagnostic missing at line %d: %+v", line, result.Diagnostics)
			}
		})
	}
}
