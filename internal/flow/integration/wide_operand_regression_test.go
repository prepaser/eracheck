package integration

import (
	"fmt"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/analyzer"
)

func TestWidePrintValueChecksEveryOperand(t *testing.T) {
	for _, count := range []int{32767, 32768, 65536} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nSKIPDISP 0\nPRINTV " +
				strings.Repeat("0,", count-1) + "1/USER_Z\nRETURN\n"
			result := analyzeSource(t, source, analyzer.Options{Engine: "emuera-em", AnalysisLevel: "medium"})
			if !hasDiagnostic(result, "ERA146", 5) {
				t.Fatalf("missing tracked zero divisor with %d operands: %+v", count, result.Diagnostics)
			}
		})
	}
}
