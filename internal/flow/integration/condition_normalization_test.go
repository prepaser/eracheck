package integration

import (
	"slices"
	"testing"
)

func TestNormalizedConditionsReportOnlyProvenDeadBranch(t *testing.T) {
	const endIf = "ENDIF\n"
	source := testMainHeader +
		"IF !(X != 0) && X > 0\n" +
		"PRINTL dead\n" +
		endIf +
		"IF !(X != 0) && X == 0\n" +
		"PRINTL reachable\n" +
		endIf +
		"IF !(RAND:2 != 0) && RAND:2 > 0\n" +
		"PRINTL unknown\n" +
		endIf
	result := analyzeMain(t, []byte(source), 0o644, Options{})
	lines := diagnosticLines(result.Diagnostics, "ERA200")
	if !slices.Equal(lines, []int{3}) {
		t.Fatalf("ERA200 lines = %v, diagnostics = %+v", lines, result.Diagnostics)
	}
}
