package integration

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestBuiltinPrefixCompletesBeforeDivision(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, expression := range []string{"ABS(2)", "ABS(-2)", "SIGN(2)", "MAX(1,2)", "MIN(1,2)", "LIMIT(2,1,3)", "INRANGE(2,1,3)", "SQRT(4)", "POWER(2,3)"} {
			source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nPRINTV " + expression + "+1/USER_Z\nPRINTV 1/USER_Z\nRETURN\n"
			result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
			if !hasDiagnostic(result, "ERA146", 4) || hasDiagnostic(result, "ERA146", 5) {
				t.Errorf("%s %s: %+v", engine, expression, result.Diagnostics)
			}
		}
	}
}

func TestBuiltinPrefixExceptionalInputIsNotAssumedComplete(t *testing.T) {
	for _, expression := range []string{"ABS((-9223372036854775807-1))", "SQRT(-1)"} {
		source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nPRINTV " + expression + "+1/USER_Z\nRETURN\n"
		result := analyzeSource(t, source, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
		if hasDiagnostic(result, "ERA146", 4) {
			t.Errorf("%s: %+v", expression, result.Diagnostics)
		}
	}
}

func TestBuiltinPrefixDoesNotOverrideUserMethod(t *testing.T) {
	source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nPRINTV ABS(2)+1/USER_Z\nRETURN\n@ABS(ARG)\n#FUNCTION\nRETURNF 1/0\n"
	result := analyzeSource(t, source, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
	if hasDiagnostic(result, "ERA146", 4) {
		t.Fatalf("user method failure precedes division: %+v", result.Diagnostics)
	}
}
