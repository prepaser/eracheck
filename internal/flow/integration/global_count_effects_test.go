package integration

import (
	"fmt"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestCallPreservesOnlyUnwrittenCountElements(t *testing.T) {
	for _, test := range []struct {
		name, body string
		value      int
	}{
		{"direct", "COUNT=0", 0},
		{"element-zero", "COUNT:0=0", 0},
		{"empty-repeat", "REPEAT 0\nREND", 0},
		{"repeat-break", "REPEAT 1\nBREAK\nREND", 1},
		{"other-element", "COUNT:1=0", 9},
		{"no-write", "", 9},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(test.name+"/"+engine, func(t *testing.T) {
				source := fmt.Sprintf("@MAIN\nCOUNT=9\nCALL USER_F\nIF COUNT==9\nPRINTL retained\nENDIF\nPRINTV 1/COUNT\nRETURN\n@USER_F\n%s\nRETURN\n", test.body)
				result := analyzeSource(t, source, model.Config{Engine: engine, AnalysisLevel: "full"})
				trueCondition := false
				for _, diagnostic := range result.Diagnostics {
					trueCondition = trueCondition || diagnostic.Code == "ERA200" && diagnostic.Line == 4 && strings.Contains(diagnostic.Message, "provably true")
				}
				if trueCondition != (test.value == 9) {
					t.Fatalf("COUNT==9 proof = %t, want %t: %+v", trueCondition, test.value == 9, result.Diagnostics)
				}
				if got := hasDiagnostic(result, "ERA146", 7); got != (test.value == 0) {
					t.Fatalf("zero-divisor error = %t, want %t: %+v", got, test.value == 0, result.Diagnostics)
				}
			})
		}
	}
}
