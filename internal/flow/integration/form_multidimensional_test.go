package integration

import (
	"fmt"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestAbsentFormCallsPreserveMultidimensionalElements(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, dim := range []string{"2,2", "2,2,2"} {
			t.Run(engine+"/"+dim, func(t *testing.T) {
				suffix := ":0"
				if dim == "2,2,2" {
					suffix += ":0"
				}
				source := fmt.Sprintf("@MAIN\n#DIM USER_Z\n#DIMS USER_S,%s\nUSER_Z=0\nUSER_S:0%s '= \"MISSING\"\nUSER_S:1%s '= \"OTHER\"\nTRYCALLFORM %%USER_S:0%s%%,1\nTRYCALLFORM %%USER_S:1%s%%,1\nPRINTV 1/USER_Z\nRETURN\n", dim, suffix, suffix, suffix, suffix)
				result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				for _, want := range []struct {
					code string
					line int
				}{{"ERA202", 7}, {"ERA202", 8}, {"ERA146", 9}} {
					if !hasDiagnostic(result, want.code, want.line) {
						t.Errorf("missing %s at line %d: %+v", want.code, want.line, result.Diagnostics)
					}
				}
			})
		}
	}
}

func TestMultidimensionalFormTargetOverwrite(t *testing.T) {
	for _, tc := range []struct {
		name, target string
		missing      bool
	}{
		{"same", "USER_S:1:0", false},
		{"other", "USER_S:0:0", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := "@MAIN\n#DIMS USER_S,2,2\nUSER_S:0:0 '= \"MISSING\"\nUSER_S:1:0 '= \"OTHER\"\nTRYCALLFORM %USER_S:0:0%\n" + tc.target + " '= \"PRESENT\"\nTRYCALLFORM %USER_S:1:0%\nRETURN\n@PRESENT\nRETURN\n"
			result := analyzeSource(t, source, model.Config{World: "closed", AnalysisLevel: "full"})
			if got := hasDiagnostic(result, "ERA202", 7); got != tc.missing {
				t.Fatalf("missing target = %v, want %v: %+v", got, tc.missing, result.Diagnostics)
			}
		})
	}
}
