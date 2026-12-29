package integration

import (
	"fmt"

	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestFunctionResultsFeedNamedArrayRangeDiagnostics(t *testing.T) {
	source := `@BOUND_START
#FUNCTION
RETURNF 4
@BOUND_END
#FUNCTION
RETURNF 6
@UNKNOWN(ARG)
#FUNCTION
RETURNF ARG
@MAIN
#DIM MAYBE
PRINTV VARSETEX("NUMBERS", 0, 0, BOUND_START(), BOUND_END())
PRINTV VARSETEX("NUMBERS", 0, 0, BOUND_START(), 5)
PRINTV VARSETEX("NUMBERS", 0, 0, BOUND_START(), UNKNOWN(MAYBE))
`
	result := analyzeWithFile(t, testGlobalsFile, "#DIM GLOBAL NUMBERS, 5\n", source, 0o600, model.Config{Engine: testEngineEM})
	failures := diagnosticLines(result.Diagnostics, "ERA178")
	if fmt.Sprint(failures) != "[12]" {
		t.Fatalf("ERA178 lines = %v, diagnostics = %#v", failures, result.Diagnostics)
	}
}
