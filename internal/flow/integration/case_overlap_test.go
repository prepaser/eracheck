package integration

import (
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"

	"path/filepath"
	"slices"
	"testing"
)

func TestEmptyCasePredecessorDoesNotReportOverlap(t *testing.T) {
	result := analyzeCaseOverlap(t, "CASE 1\n; comment-only case\nCASE 1\nPRINTL live")
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA133" {
			t.Fatalf("comment-only CASE predecessor reported overlap: %+v", result.Diagnostics)
		}
	}
}

func TestExecutableCasePredecessorStillReportsOverlap(t *testing.T) {
	result := analyzeCaseOverlap(t, "CASE 1\nPRINTL first\nCASE 1\nPRINTL second")
	if !slices.ContainsFunc(result.Diagnostics, func(d flowreport.Diagnostic) bool { return d.Code == "ERA133" && d.Line == 5 }) {
		t.Fatalf("executable CASE predecessor did not report overlap: %+v", result.Diagnostics)
	}
}

func TestControlCasePredecessorStillReportsOverlap(t *testing.T) {
	result := analyzeCaseOverlap(t, "CASE 1\nIF FLAG\nENDIF\nCASE 1\nPRINTL second")
	if !slices.ContainsFunc(result.Diagnostics, func(d flowreport.Diagnostic) bool { return d.Code == "ERA133" && d.Line == 6 }) {
		t.Fatalf("control-only CASE predecessor did not report overlap: %+v", result.Diagnostics)
	}
}

func TestEmptyCaseComparisonReportsItsCause(t *testing.T) {
	result := analyzeCaseOverlap(t, "CASE IS < (-9223372036854775807-1)\nPRINTL none\nCASE IS > 9223372036854775807\nPRINTL none\nCASE 3 TO 1\nPRINTL none")
	want := map[int]string{
		3: "CASE comparison cannot match any integer",
		5: "CASE comparison cannot match any integer",
		7: "CASE range 3 TO 1 is empty because its lower bound exceeds its upper bound",
	}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code != "ERA152" {
			continue
		}
		if message, ok := want[diagnostic.Line]; !ok || diagnostic.Message != message {
			t.Fatalf("unexpected ERA152: %+v", diagnostic)
		}
		delete(want, diagnostic.Line)
	}
	if len(want) != 0 {
		t.Fatalf("missing ERA152 at %v: %+v", want, result.Diagnostics)
	}
}

func analyzeCaseOverlap(t *testing.T, body string) flowreport.Result {
	t.Helper()
	dir := t.TempDir()
	source := "@MAIN\nSELECTCASE VALUE\n" + body + "\nENDSELECT\n"
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	return result
}
