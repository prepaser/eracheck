package integration

import (
	"path/filepath"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestFormattedNonReturningCallMakesCallerTailUnreachable(t *testing.T) {
	tests := map[string]struct {
		source string
		line   int
	}{
		"printform": {source: `@STOP
#FUNCTION
THROW "bad"
@F
SKIPDISP 0
PRINTFORM {STOP()}
RETURN
@MAIN
CALL F
PRINTV 1 / 0
RETURN
`, line: 10},
		"returnform": {source: `@STOP
#FUNCTION
THROW "bad"
@F
RETURNFORM {STOP()}
@MAIN
CALL F
PRINTV 1 / 0
RETURN
`, line: 8},
		"dataform": {source: `@STOP
#FUNCTION
THROW "bad"
@F
#DIM USER_CHOICE
SKIPDISP 0
PRINTDATA USER_CHOICE
DATALIST
DATAFORM {STOP()}
ENDLIST
ENDDATA
RETURN
@MAIN
CALL F
PRINTV 1 / 0
RETURN
`, line: 15},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(test.source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
			if err != nil {
				t.Fatal(err)
			}
			if hasDiagnostic(result, "ERA146", test.line) {
				t.Fatalf("formatted non-returning call left a reachable caller tail: %+v", result.Diagnostics)
			}
		})
	}
}

func TestFormattedDataChoicesStayConservative(t *testing.T) {
	source := `@STOP
#FUNCTION
THROW "bad"
@F
#DIM USER_CHOICE
SKIPDISP 0
PRINTDATA USER_CHOICE
DATALIST
DATAFORM 0
ENDLIST
DATALIST
DATAFORM {STOP()}
ENDLIST
ENDDATA
RETURN
@MAIN
CALL F
PRINTV 1 / 0
RETURN
`
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA146", 18) {
		t.Fatalf("multi-entry DATAFORM was treated as definitely non-returning: %+v", result.Diagnostics)
	}
}
