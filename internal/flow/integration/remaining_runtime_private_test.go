package integration

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestResourceFactLineageRefinesCertifiedExistenceEdge(t *testing.T) {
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
	result := analyzeMain(t, []byte(source), 0o644, model.Config{Engine: "emuera-em"})
	for _, line := range []int{3, 8} {
		if !hasDiagnostic(result, "ERA200", line) {
			t.Fatalf("missing certified branch diagnostic at line %d: %#v", line, result.Diagnostics)
		}
	}
}

func TestAbstractFlowDoesNotCertifyUnresolvedCallEvaluation(t *testing.T) {
	source := "@MAIN\n#DIM CONST ZERO = 0\nVALUE = UNKNOWN_METHOD(1 / ZERO)\n"
	result := analyzeMain(t, []byte(source), 0o644, model.Config{})
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA146" {
			t.Fatal("unresolved call acquired an authenticated argument evaluation policy")
		}
	}
}
