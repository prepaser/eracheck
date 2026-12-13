package integration

import (
	"fmt"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestRepeatedSkipDisplayRespectsChangedValue(t *testing.T) {
	for _, engine := range []string{"common", testEngineEM, testEngine1824} {
		for _, next := range []int{0, 1} {
			t.Run(fmt.Sprintf("%s/%d", engine, next), func(t *testing.T) {
				source := fmt.Sprintf("@MAIN\n#DIM USER_I\n#DIM USER_Z\nUSER_I=1\nUSER_Z=0\nSKIPDISP USER_I\nSKIPDISP 0\nSKIPDISP USER_I\nPRINTV 1/USER_Z\nUSER_I=%d\nSKIPDISP USER_I\nPRINTV 1/USER_Z\nSKIPDISP 0\nPRINTV 1/USER_Z\nRETURN\n", next)
				result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if hasDiagnostic(result, "ERA146", 9) || hasDiagnostic(result, "ERA146", 12) != (next == 0) || hasDiagnostic(result, "ERA146", 14) != (next == 1) {
					t.Fatalf("unexpected diagnostics: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestNestedDisplayBranchUsesMatchingOutputOccurrence(t *testing.T) {
	for _, engine := range []string{"common", testEngineEM, testEngine1824} {
		for _, initial := range []int{0, -1} {
			t.Run(fmt.Sprintf("%s/%d", engine, initial), func(t *testing.T) {
				source := fmt.Sprintf("@MAIN\n#DIM USER_Z\n#DIM USER_W\nUSER_Z=0\nUSER_W=%d\nSKIPDISP 0\nPRINTV ++USER_W\nIF USER_W\nSKIPDISP 1\nIF USER_W\nUSER_W=0\nENDIF\nENDIF\nUSER_W=1\nIF USER_W\nPRINTV 1/USER_Z\nPRINTV ++USER_W\nENDIF\nSKIPDISP 0\nPRINTV 1/USER_Z\nRETURN\n", initial)
				result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if hasDiagnostic(result, "ERA146", 16) != (initial == -1) || hasDiagnostic(result, "ERA146", 20) != (initial == 0) {
					t.Fatalf("unexpected diagnostics: %+v", result.Diagnostics)
				}
			})
		}
	}
}
