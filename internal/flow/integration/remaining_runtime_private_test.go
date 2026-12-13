package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestResourceFactLineageRefinesCertifiedExistenceEdge(t *testing.T) {
	dir := t.TempDir()
	source := `@MAIN
IF !SPRITECREATED("asset")
IF SPRITEWIDTH("asset") != 0
PRINTL dead
ENDIF
ENDIF
IF !MAP_EXIST("items")
IF MAP_EXIST("items")
PRINTL dead
ENDIF
ENDIF
`
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
	result, err := AnalyzeWithOptions(dir, model.Config{Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []int{3, 8} {
		if !hasDiagnostic(result, "ERA200", line) {
			t.Fatalf("missing certified branch diagnostic at line %d: %#v", line, result.Diagnostics)
		}
	}
}

func TestAbstractFlowDoesNotCertifyUnresolvedCallEvaluation(t *testing.T) {
	dir := t.TempDir()
	source := "@MAIN\n#DIM CONST ZERO = 0\nVALUE = UNKNOWN_METHOD(1 / ZERO)\n"
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
	result, err := AnalyzeWithOptions(dir, model.Config{})
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA146" {
			t.Fatal("unresolved call acquired an authenticated argument evaluation policy")
		}
	}
}
