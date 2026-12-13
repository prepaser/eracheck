package integration

import (
	"path/filepath"
	"strings"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestForInitializedEndPreservesCreatedGraphics(t *testing.T) {
	assertForCreatedGraphics(t, `@MAIN
#DIM USER_I
#DIM USER_N
USER_I = 0
GDISPOSE 0
FOR USER_I, 10, USER_I + 2
GCREATE 0, 10, 10
NEXT
USER_N = GCREATE(0, 0, 1)
RETURN
`)
}

func TestForIndexedInitializedEndPreservesCreatedGraphics(t *testing.T) {
	assertForCreatedGraphics(t, `@MAIN
#DIM USER_I
#DIM USER_N
USER_I = 0
GDISPOSE 0
FOR USER_I:0, 10, USER_I + 2
GCREATE 0, 10, 10
NEXT
USER_N = GCREATE(0, 0, 1)
RETURN
`)
}

func assertForCreatedGraphics(t *testing.T, source string) {
	t.Helper()
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0644)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA178" {
			t.Fatalf("ignored GCREATE dimensions were validated: %+v", diagnostic)
		}
	}
	before, loop, ok := strings.Cut(source, "FOR USER_I")
	if !ok {
		t.Fatal("missing FOR header")
	}
	_, after, ok := strings.Cut(loop, "\nNEXT\n")
	if !ok {
		t.Fatal("missing NEXT")
	}
	control := before + "GDISPOSE 0\nPRINTL control\nPRINTL control\n" + after
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(control), 0644)
	result, err = AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result, "ERA178")
	if !hasDiagnostic(result, "ERA178", 9) {
		t.Fatalf("absent graphics did not expose invalid dimensions: %+v", result.Diagnostics)
	}
}
