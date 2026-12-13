package integration

import (
	"fmt"
	"slices"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestDisplayStateAcrossRandomConditions(t *testing.T) {
	tests := []struct {
		name, condition, functions string
		skip                       int
		want                       []int
	}{
		{"rand", "RAND(2)", "", 0, []int{8, 12}},
		{"nested builtin", "ABS(RAND(2))", "", 0, []int{8, 12}},
		{"output skipped", "RAND(2)", "", 1, nil},
		{"overridden rand", "RAND(2)", "@RAND(ARG)\n#FUNCTION\nSKIPDISP 1\nRETURNF 1\n", 0, nil},
		{"overridden nested rand", "ABS(RAND(2))", "@RAND(ARG)\n#FUNCTION\nSKIPDISP 1\nRETURNF 1\n", 0, nil},
		{"argument changes display", "RAND(CHANGE())", "@CHANGE\n#FUNCTION\nSKIPDISP 1\nRETURNF 2\n", 0, nil},
	}
	for _, test := range tests {
		for _, engine := range []string{"common", testEngineEM, testEngine1824} {
			for _, level := range []string{"medium", "full"} {
				t.Run(test.name+"/"+engine+"/"+level, func(t *testing.T) {
					source := fmt.Sprintf("@MAIN\n#DIM USER_Z\n#DIM USER_X\nSKIPDISP %d\nUSER_Z=0\nUSER_X=1\nIF %s\nPRINTV 1/USER_Z\nELSE\nUSER_X=0\nENDIF\nPRINTV 1/USER_X\nRETURN\n%s", test.skip, test.condition, test.functions)
					result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: level})
					var got []int
					for _, diagnostic := range result.Diagnostics {
						if diagnostic.Code == "ERA146" {
							got = append(got, diagnostic.Line)
						}
					}
					if !slices.Equal(got, test.want) {
						t.Fatalf("divisor lines = %v, want %v: %+v", got, test.want, result.Diagnostics)
					}
				})
			}
		}
	}
}
