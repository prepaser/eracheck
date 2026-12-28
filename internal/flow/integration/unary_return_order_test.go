package integration

import (
	"fmt"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestUnaryMinusOrderedRuntime(t *testing.T) {
	cases := []struct {
		name, body string
		line       int
	}{
		{"print", "PRINTV 1/(-(USER_X++))\nRETURN", 5},
		{"return", "RETURN 1/(-(USER_X++))", 5},
		{"return multiple", "RETURN USER_X++,1/(-(USER_X++))", 5},
		{"returnf", "RETURNF 1/(-(USER_X++))", 6},
	}
	for _, tc := range cases {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			for _, initial := range []int{-2, -1, 0, 1} {
				t.Run(fmt.Sprintf("%s/%s/%d", tc.name, engine, initial), func(t *testing.T) {
					header := "@MAIN\n#DIM USER_X\nSKIPDISP 0\n"
					if tc.name == "returnf" {
						header = "@MAIN\n#FUNCTION\n#DIM USER_X\nSKIPDISP 0\n"
					}
					src := fmt.Sprintf("%sUSER_X=%d\n%s\n", header, initial, tc.body)
					result := analyzeSource(t, src, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
					want := initial == -1
					if tc.name == "return multiple" {
						want = initial == -2
					}
					if got := hasDiagnostic(result, "ERA146", tc.line); got != want {
						t.Fatalf("diagnostics = %+v, want ERA146=%v", result.Diagnostics, want)
					}
				})
			}
		}
	}
}

func TestReturnOrderedRejectsStringOperand(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		t.Run(engine, func(t *testing.T) {
			src := "@MAIN\n#DIM USER_X\nUSER_X=-1\nRETURN 1/(-(USER_X++)),\"bad\"\n"
			result := analyzeSource(t, src, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
			if hasDiagnostic(result, "ERA146", 4) {
				t.Fatalf("diagnostics = %+v", result.Diagnostics)
			}
		})
	}
}
