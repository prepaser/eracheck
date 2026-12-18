package integration

import (
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestConstantArithmeticArraySelectorsPreserveLineage(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, tc := range []struct {
			name, body, tail string
			want             bool
		}{
			{"compound shift", "USER_A:1=5\nUSER_A:(0+1)<<=2", "PRINTV 1/(USER_A:1-20)", true},
			{"arithmetic assignment", "USER_A:(0+1)=5", "PRINTV 1/(USER_A:1-5)", true},
			{"arithmetic value", "USER_A:(0+1)=(2+3)", "PRINTV 1/(USER_A:1-5)", true},
			{"arithmetic read", "USER_A:1=5", "PRINTV 1/(USER_A:(0+1)-5)", true},
			{"compound addition", "USER_A:1=5\nUSER_A:(0+1)+=2", "PRINTV 1/(USER_A:1-7)", true},
			{"nested arithmetic", "USER_A:(2*2-3)=5", "PRINTV 1/(USER_A:(1+0)-5)", true},
			{"division in selector", "USER_A:(1/1)=5", "PRINTV 1/(USER_A:1-5)", true},
			{"no stale value after mutation", "USER_A:1=5\nUSER_N=0\nUSER_A:(++USER_N)=7", "PRINTV 1/(USER_A:1-5)", false},
			{"unreachable after selector failure", "USER_A:(1/0)=5", "PRINTV 1/(USER_A:1-5)", false},
			{"different array element", "USER_A:(0+1)=5", "PRINTV 1/(USER_A:2-5)", false},
			{"unknown selector may overwrite", "USER_A:1=5\nUSER_A:(ARG+1)=7", "PRINTV 1/(USER_A:1-5)", false},
		} {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				prefix := "@MAIN\n#DIM USER_A,3\n#DIM USER_N\n" + tc.body + "\n"
				line := strings.Count(prefix, "\n") + 1
				result := analyzeSource(t, prefix+tc.tail+"\n", model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if got := hasDiagnostic(result, "ERA146", line); got != tc.want {
					t.Fatalf("tail division = %t, want %t: %+v", got, tc.want, result.Diagnostics)
				}
			})
		}
	}
}

func TestConstantArithmeticMultidimensionalSelector(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		source := "@MAIN\n#DIM USER_A,3,3\nUSER_A:(0+1):(1+1)=5\nUSER_A:1:(1+1)<<=2\nPRINTV 1/(USER_A:1:2-20)\n"
		result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
		if !hasDiagnostic(result, "ERA146", 5) {
			t.Errorf("%s: %+v", engine, result.Diagnostics)
		}
	}
}
