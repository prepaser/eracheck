package integration

import "testing"

func TestArraySortZeroCountPreservesArrayFacts(t *testing.T) {
	result := analyzeMain(t, []byte(`@MAIN
#DIM USER_A,3
USER_A:0=2
USER_A:1=1
USER_A:2=0
ARRAYSORT USER_A,FORWARD,99,0
IF USER_A:0==0
PRINTV 1/0
ENDIF
RETURN
`), 0o644, Options{})
	if hasAnyDiagnostic(result, "ERA146") {
		t.Fatalf("zero-count sort invalidated a reachable array fact: %#v", result.Diagnostics)
	}
}
