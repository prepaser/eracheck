package integration

import (
	"path/filepath"
	"slices"
	"testing"
)

func TestNormalizedConditionsReportOnlyProvenDeadBranch(t *testing.T) {
	directory := t.TempDir()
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
	mustWriteFile(t, filepath.Join(directory, testMainFile), []byte(source), 0644)
	result, err := Analyze(directory)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if !slices.Equal(lines, []int{3}) {
		t.Fatalf("ERA200 lines = %v, diagnostics = %+v", lines, result.Diagnostics)
	}
}
