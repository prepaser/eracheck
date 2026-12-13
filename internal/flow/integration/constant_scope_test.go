package integration

import (
	"path/filepath"
	"testing"
)

func TestDeferredForRangeKeepsEarlierFunctionConstants(t *testing.T) {
	root := t.TempDir()
	source := "@FIRST\n#DIM CONST USER_LIMIT = 4\n#DIM VALUES,3\nFOR I,0,USER_LIMIT\nVALUES:I = 0\nNEXT\n@SECOND\n#DIM CONST USER_LIMIT = 1\nRETURN\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o644)
	result, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA164" && diagnostic.Line == 5 {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("earlier range was lost: %+v", result.Diagnostics)
	}
}
