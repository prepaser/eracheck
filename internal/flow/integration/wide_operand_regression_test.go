package integration

import (
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/analyzer"
)

func TestWidePrintValueChecksEveryOperand(t *testing.T) {
	const count = 65536
	source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nSKIPDISP 0\nPRINTV " + strings.Repeat("0,", count-1) + "1/USER_Z\nRETURN\n"
	result := analyzeSource(t, source, analyzer.Options{Engine: "emuera-em", AnalysisLevel: "medium"})
	if !hasDiagnostic(result, "ERA146", 5) {
		t.Fatalf("missing tracked zero divisor with %d operands: %+v", count, result.Diagnostics)
	}
}
