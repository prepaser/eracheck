package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"testing"
)

func TestFunctionParameterValidationRespectsAnalysisAndConditionalState(t *testing.T) {
	for _, conditional := range []bool{false, true} {
		for _, level := range []string{"light", "medium", "heavy", "full"} {
			t.Run(level+map[bool]string{false: "/active", true: "/unknown"}[conditional], func(t *testing.T) {
				source := "@F(1)\nRETURN\n@G(OUT=0)\n#DIM REF OUT\nRETURN\n"
				if conditional {
					source = "[IF_FEATURE]\n" + source + "[ENDIF]\n"
				}
				source += "@MAIN\nRETURN\n"
				result := analyzeSource(t, source, model.Config{AnalysisLevel: level})
				count := 0
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code == "ERA176" {
						count++
					}
				}
				want := 2
				if conditional {
					want = 0
				}
				if count != want {
					t.Fatalf("ERA176 count = %d, want %d: %+v", count, want, result.Diagnostics)
				}
			})
		}
	}
}
