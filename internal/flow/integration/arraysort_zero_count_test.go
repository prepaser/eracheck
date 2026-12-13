package integration

import (
	"path/filepath"
	"testing"
)

func TestArraySortZeroCountPreservesArrayFacts(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(`@MAIN
#DIM USER_A,3
USER_A:0=2
USER_A:1=1
USER_A:2=0
ARRAYSORT USER_A,FORWARD,99,0
IF USER_A:0==0
PRINTV 1/0
ENDIF
RETURN
`), 0o644)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA146" {
			t.Fatalf("zero-count sort invalidated a reachable array fact: %#v", result.Diagnostics)
		}
	}
}
