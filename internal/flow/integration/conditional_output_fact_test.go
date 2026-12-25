package integration

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestConditionalPlainOutputPreservesFacts(t *testing.T) {
	for _, command := range []string{"PRINT", "PRINTL"} {
		t.Run(command, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_K\n#DIM USER_N\nUSER_K=0\n[IF FLAG]\n" + command + " outer\n[ENDIF]\nSKIPDISP 0\nUSER_N=0\nPRINTV 1/USER_K\nPRINTV 1/USER_N\nRETURN\n"
			result := analyzeSource(t, source, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
			if !hasDiagnostic(result, "ERA146", 10) || hasDiagnostic(result, "ERA146", 11) {
				t.Fatalf("conditional output lost a fact: %+v", result.Diagnostics)
			}
		})
	}
}
