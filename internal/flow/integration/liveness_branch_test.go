package integration

import (
	"path/filepath"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestBranchLocalDivisorsRetainTheirValues(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(`@MAIN(ARG)
#DIM USER_X
#DIM USER_Y
USER_X = 0
USER_Y = 0
IF ARG
PRINTV 1 / USER_X
ELSE
PRINTV 1 / USER_Y
ENDIF
RETURN
`), 0o600)
	for _, level := range []string{"medium", "full"} {
		result, err := AnalyzeWithOptions(root, model.Config{AnalysisLevel: level})
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range []int{7, 9} {
			if !hasDiagnostic(result, "ERA146", line) {
				t.Fatalf("%s: missing branch divisor at %d: %+v", level, line, result.Diagnostics)
			}
		}
	}
}

func TestForwardTerminalWorkRechecksAfterCallCut(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(`@MAIN
#DIM USER_N
#DIM USER_Z
SKIPDISP 0
USER_G=0
IF FLAG:0
CALL USER_STOP
USER_N=1
ELSE
USER_N=0
ENDIF
PRINTV 1/USER_N
USER_Z=0
PRINTV 1/USER_Z
RETURN
@USER_STOP
#DIM USER_R
USER_R=1/USER_G
RETURN
`), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA146", 7) || !hasDiagnostic(result, "ERA146", 12) || hasDiagnostic(result, "ERA146", 14) {
		t.Fatalf("diagnostics = %+v", result.Diagnostics)
	}
}
