package integration

import (
	"fmt"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestBatchAssignmentTracksRHSBeforeSelectors(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, test := range []struct {
			name, setup, target, values string
			bounds, tail                bool
		}{
			{"unrelated mutation", "USER_I=1\nUSER_N=0", "USER_A:USER_I", "USER_N++,2,3,4", true, false},
			{"unrelated mutation in range", "USER_I=0\nUSER_N=0", "USER_A:USER_I", "USER_N++,2,3,4", false, true},
			{"increment selector", "USER_I=0", "USER_A:USER_I", "++USER_I,2,3,4", true, false},
			{"selector becomes invalid", "USER_I=3", "USER_A:USER_I", "++USER_I,2,3,4", true, false},
			{"selector becomes negative", "USER_I=0", "USER_A:USER_I", "--USER_I,2,3,4", true, false},
			{"decrement selector", "USER_I=1", "USER_A:USER_I", "--USER_I,2,3,4", false, true},
			{"multiple updates", "USER_I=0", "USER_A:USER_I", "USER_I++,USER_I++,3,4", true, false},
			{"updated value read", "USER_I=0", "USER_A:USER_I", "++USER_I,USER_I,3,4", true, false},
			{"nested update", "USER_I=0", "USER_A:USER_I", "(++USER_I)+0,USER_I,3,4", true, false},
			{"earlier update makes division complete", "USER_I=0", "USER_A:1", "--USER_I,1/USER_I,3,4", true, false},
		} {
			t.Run(fmt.Sprintf("%s/%s", engine, test.name), func(t *testing.T) {
				prefix := "@MAIN\n#DIM USER_A,4\n#DIM USER_I\n#DIM USER_N\n#DIM USER_L\nSKIPDISP 0\n" + test.setup + "\n"
				line := 1 + strings.Count(prefix, "\n")
				source := prefix + test.target + "=" + test.values + "\nUSER_L=0\nPRINTV 1/USER_L\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if hasDiagnostic(result, "ERA138", line) != test.bounds || hasDiagnostic(result, "ERA146", line+2) != test.tail {
					t.Fatalf("diagnostics: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestBatchRHSFailureAfterMutation(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		t.Run(engine, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_A,4\n#DIM USER_I\n#DIM USER_L\nSKIPDISP 0\nUSER_I=1\nUSER_A:0=--USER_I,1/USER_I,3,4\nUSER_L=0\nPRINTV 1/USER_L\nRETURN\n"
			result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
			if !hasDiagnostic(result, "ERA146", 7) || hasDiagnostic(result, "ERA146", 9) {
				t.Fatalf("diagnostics: %+v", result.Diagnostics)
			}
		})
	}
}

func TestBatchAssignmentTrackedMultiDimensionalSelector(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, test := range []struct {
			name, setup string
			bounds      bool
		}{
			{"updated in range", "USER_I=1", false},
			{"updated span overflow", "USER_I=2", true},
			{"updated selector overflow", "USER_I=4", true},
		} {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				source := "@MAIN\n#DIM USER_A,2,4\n#DIM USER_I\n#DIM USER_L\nSKIPDISP 0\n" + test.setup + "\nUSER_A:1:USER_I=--USER_I,2,3,4\nUSER_L=0\nPRINTV 1/USER_L\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if hasDiagnostic(result, "ERA138", 7) != test.bounds || hasDiagnostic(result, "ERA146", 9) == test.bounds {
					t.Fatalf("diagnostics: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestBatchAssignmentUpdatesEarlierAxis(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, initial := range []int{0, 1} {
			t.Run(fmt.Sprintf("%s/%d", engine, initial), func(t *testing.T) {
				source := fmt.Sprintf("@MAIN\n#DIM USER_A,2,4\n#DIM USER_I\n#DIM USER_L\nSKIPDISP 0\nUSER_I=%d\nUSER_A:USER_I:0=++USER_I,2\nUSER_L=0\nPRINTV 1/USER_L\nRETURN\n", initial)
				result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if hasDiagnostic(result, "ERA138", 7) != (initial == 1) || hasDiagnostic(result, "ERA146", 9) != (initial == 0) {
					t.Fatalf("diagnostics: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestBatchLaterSelectorFailurePrecedesBounds(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		t.Run(engine, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_A,2,4\n#DIM USER_I\n#DIM USER_Z\n#DIM USER_L\nSKIPDISP 0\nUSER_I=1\nUSER_Z=0\nUSER_A:USER_I:(1/USER_Z)=++USER_I,2\nUSER_L=0\nPRINTV 1/USER_L\nRETURN\n"
			result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
			if !hasDiagnostic(result, "ERA146", 9) || hasDiagnostic(result, "ERA138", 9) || hasDiagnostic(result, "ERA146", 11) {
				t.Fatalf("diagnostics: %+v", result.Diagnostics)
			}
		})
	}
}
