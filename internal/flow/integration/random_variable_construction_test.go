package integration

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestRandomVariableConstructionPolicy(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, level := range []string{"light", "full"} {
			for _, tc := range []struct {
				name, setting, expression string
				zero                      bool
			}{
				{"disabled zero", "NO", "1/0+(0?RAND:0#0)", false},
				{"enabled zero", "YES", "1/0+(0?RAND:0#0)", true},
				{"positive bound", "NO", "1/0+(0?RAND:1#0)", true},
				{"computed bound", "NO", "1/0+(0?RAND:(1-1)#0)", true},
				{"disabled string", "NO", `1/0+(0?RAND:"missing"#0)`, false},
				{"disabled string first", "NO", `(0?RAND:"missing"#0)+1/0`, false},
				{"enabled string", "YES", `1/0+(0?RAND:"missing"#0)`, true},
			} {
				t.Run(engine+"/"+level+"/"+tc.name, func(t *testing.T) {
					config := "Imitate behavior for RAND:" + tc.setting + "\nCompatiRAND:" + tc.setting + "\n"
					result := analyzeWithFile(t, "emuera.config", config, "@SYSTEM_TITLE\nPRINTV "+tc.expression+"\nQUIT\n", 0o600, model.Config{Engine: engine, AnalysisLevel: level})
					zero := false
					for _, diagnostic := range result.Diagnostics {
						zero = zero || diagnostic.Code == "ERA146"
					}
					if zero != tc.zero {
						t.Fatalf("ERA146 = %v, want %v: %+v", zero, tc.zero, result.Diagnostics)
					}
				})
			}
		}
	}
}
