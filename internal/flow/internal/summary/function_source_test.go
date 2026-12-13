package summary

import (
	"strings"
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func TestSummarySourceSignatureCarriesCompleteBodyLines(t *testing.T) {
	lines := []string{"@F", "#FUNCTION", "#DIM DYNAMIC RETVAL", "RETVAL = 7", "RETURNF RETVAL"}
	function := flowir.Function{Name: "F", Expression: true, Definite: true}
	body := summaryTestBodies("test.erb", lines, map[string]flowir.Function{"F": function})["F"]
	header, declarations, count, endLine, sourceLines := summarySourceSignature(body, true)
	if header != "@F" || len(declarations) != 1 || count != 4 || endLine != 5 || len(sourceLines) != count {
		t.Fatalf("summary source witness = %q, %#v, %d, %d, %#v", header, declarations, count, endLine, sourceLines)
	}
	for index, line := range sourceLines {
		if line.Index != index || !strings.HasPrefix(line.Identity, "test.erb:") || line.Source == "" || line.SHA256 == "" {
			t.Fatalf("source line %d is incomplete: %#v", index, line)
		}
	}
}
