package integration

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestFunctionResultsFeedNamedArrayRangeDiagnostics(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, testGlobalsFile), []byte("#DIM GLOBAL NUMBERS, 5\n"), 0o600)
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
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	var failures []int
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA178" {
			failures = append(failures, diagnostic.Line)
		}
	}
	if fmt.Sprint(failures) != "[12]" {
		t.Fatalf("ERA178 lines = %v, diagnostics = %#v", failures, result.Diagnostics)
	}
}
