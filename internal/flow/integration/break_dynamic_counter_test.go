package integration

import (
	"fmt"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestBreakUsesCurrentForCounterSelector(t *testing.T) {
	for _, test := range []struct {
		name, selector, condition string
		want                      bool
	}{
		{name: "changed", selector: "1", condition: "USER_A:1 != 10"},
		{name: "unchanged", selector: "0", condition: "USER_A:1 != 9", want: true},
		{name: "unknown", selector: "RAND(2)", condition: "USER_A:1 != 10"},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			for _, level := range []string{"medium", "heavy", "full"} {
				t.Run(test.name+"/"+engine+"/"+level, func(t *testing.T) {
					source := fmt.Sprintf("@MAIN\n#DIM USER_A,3\n#DIM USER_I\nUSER_I=0\nUSER_A:0=9\nUSER_A:1=9\nFOR USER_A:USER_I,0,2\nUSER_I=%s\nBREAK\nNEXT\nIF %s\nPRINTL wrong\nENDIF\nRETURN\n", test.selector, test.condition)
					result := analyzeSource(t, source, model.Config{Engine: engine, AnalysisLevel: level})
					if got := hasDiagnostic(result, "ERA200", 11); got != test.want {
						t.Fatalf("ERA200 = %t, want %t: %+v", got, test.want, result.Diagnostics)
					}
				})
			}
		}
	}
}

func TestBreakSelectorLineagesCanReferToOtherCounters(t *testing.T) {
	source := "@MAIN\n#DIM USER_A,2\n#DIM USER_B,2\nUSER_A=0\nUSER_A:1=9\nUSER_B=0\nFOR USER_A:USER_B,0,2\nFOR USER_B:USER_A,0,2\nBREAK\nNEXT\nUSER_B=0\nBREAK\nNEXT\nIF USER_A:1 != 9\nPRINTL wrong\nENDIF\nRETURN\n"
	result := analyzeSource(t, source, model.Config{Engine: "emuera-em", AnalysisLevel: "full"})
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" && diagnostic.Line == 14 && !strings.Contains(diagnostic.Message, "provably false") {
			t.Fatalf("incorrect condition after nested BREAK: %+v", diagnostic)
		}
	}
}
