package integration

import (
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func hasInitialStateDiagnostic(result model.SemanticResult, code, message string) bool {
	for _, candidate := range result.Candidates {
		if candidate.Code == code && strings.Contains(candidate.Message, message) {
			return true
		}
	}
	return false
}

func TestMutableGlobalInitialValueIsNotACompileTimeDefault(t *testing.T) {
	for _, test := range []struct {
		name        string
		declaration string
		wantError   bool
	}{
		{name: "mutable", declaration: "#DIM USER_SIZE = 2\n", wantError: true},
		{name: "constant", declaration: "#DIM CONST USER_SIZE = 2\n", wantError: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
				"global.erh": test.declaration,
				"main.erb":   "@F(ARG=USER_SIZE)\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
			})
			got := hasInitialStateDiagnostic(result, "ERA176", "not a compile-time term")
			if got != test.wantError {
				t.Fatalf("compile-time diagnostic = %v, want %v: %#v", got, test.wantError, result.Candidates)
			}
		})
	}
}

func TestLoaderMutationReplaysUnaryMinusOperands(t *testing.T) {
	for _, expression := range []string{"-(++USER_DIM)", "-(-(++USER_DIM))", "-((USER_DIM)++)"} {
		t.Run(expression, func(t *testing.T) {
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
				"global.erh": "#DIM USER_DIM = 0\n",
				"main.erb":   "@F1(ARG=GETNUM(ITEMPRICE, \"KEY\", " + expression + "))\n#FUNCTION\nRETURNF ARG\n@F2(ARG=GETNUM(ITEMPRICE, \"KEY\", 1/(USER_DIM-1)))\n#FUNCTION\nRETURNF ARG\n@F3(ARG=GETNUM(ITEMPRICE, \"KEY\", 1/USER_DIM))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
			})
			if hasInitialStateDiagnostic(result, "ERA176", "division or remainder by zero") {
				t.Fatalf("unary loader replay left an incorrect value: %#v", result.Candidates)
			}
		})
	}
}

func TestLoaderMutationReplayRetainsKnownZeroFault(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"global.erh": "#DIM USER_DIM = 0\n",
		"main.erb":   "@F1(ARG=GETNUM(ITEMPRICE, \"KEY\", -(++USER_DIM)))\n#FUNCTION\nRETURNF ARG\n@F2(ARG=GETNUM(ITEMPRICE, \"KEY\", 1/(USER_DIM-2)))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	if !hasInitialStateDiagnostic(result, "ERA176", "division or remainder by zero") {
		t.Fatalf("known post-replay zero was missed: %#v", result.Candidates)
	}
}
