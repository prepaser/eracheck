package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"path/filepath"
	"strings"
	"testing"
)

func TestLiteralIndexChecksRespectArgumentPolicy(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM USER_A,2\nPRINTL USER_A:999\nPRINTPLAIN USER_A:999\nPRINTFORM USER_A:999\nDEBUGPRINTL USER_A:999\nDRAWLINE USER_A:999\nIF FLAG:0\nPRINTFORM {USER_A:999}\nELSE\nPRINTV USER_A:999\nENDIF\nRETURN\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	for line := 3; line <= 7; line++ {
		if hasDiagnostic(result, "ERA138", line) {
			t.Fatalf("unevaluated argument checked at line %d: %+v", line, result.Diagnostics)
		}
	}
	for _, line := range []int{9, 11} {
		if !hasDiagnostic(result, "ERA138", line) {
			t.Fatalf("evaluated argument unchecked at line %d: %+v", line, result.Diagnostics)
		}
	}
}

func TestLiteralIndexChecksContinueAfterActiveInlineMarker(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM USER_A, 1\nIF 1 ;!; && USER_A:2\nENDIF\nRETURN\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, AnalysisLevel: "full", World: "closed"})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA138", 3) {
		t.Fatalf("index after active marker was not checked: %+v", result.Diagnostics)
	}
}

func TestLongCallDoesNotBecomeMutation(t *testing.T) {
	root := t.TempDir()
	argument := "(" + strings.Repeat("1+", 39) + "1)"
	source := "@MAIN\n#DIM CONST USER_F = 1\nCALL USER_F," + strings.Repeat(argument+",", 499) + argument + "\nRETURN\n@USER_F\nRETURN\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	if hasDiagnostic(result, "ERA134", 3) || hasDiagnostic(result, "ERA100", 3) {
		t.Fatalf("call corrupted by token count: %+v", result.Diagnostics)
	}
}
