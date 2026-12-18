package integration

import (
	"fmt"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestImplicitZeroCompoundFailure(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, tc := range []struct {
			decl, target, op, rhs, code string
			want                        bool
		}{
			{"#DIM USER_N,3", "USER_N", "/=", "0", "ERA146", true},
			{"#DIM USER_N,3", "USER_N:0", "/=", "0", "ERA146", true},
			{"#DIM USER_N,3", "USER_N", "%=", "0", "ERA146", true},
			{"#DIM USER_N,3", "USER_N", "/=", "1", "ERA146", false},
			{"#DIMS USER_S,3", "USER_S", "*=", "10000", "ERA156", true},
			{"#DIMS USER_S,3", "USER_S:0", "*=", "10000", "ERA156", true},
			{"#DIMS USER_S,3", "USER_S", "*=", "3", "ERA156", false},
		} {
			source := fmt.Sprintf("@MAIN\n%s\n%s %s %s\nRETURN\n", tc.decl, tc.target, tc.op, tc.rhs)
			result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
			if got := hasDiagnostic(result, tc.code, 3); got != tc.want {
				t.Errorf("%s %s %s %s: got %v: %+v", engine, tc.target, tc.op, tc.rhs, got, result.Diagnostics)
			}
		}
	}
}
