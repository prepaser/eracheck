package integration

import (
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestCompoundArrayEvaluationOrder(t *testing.T) {
	for _, tc := range []struct {
		name, setup, assignment string
		bounds, division        bool
	}{
		{"write after read", "1", "USER_A:(USER_I++) *= USER_I", true, false},
		{"both accesses valid", "0", "USER_A:(USER_I++) *= USER_I", false, false},
		{"constant add reads once", "1", "USER_A:(USER_I++) += 1", false, false},
		{"folded add reads once", "1", "USER_A:(USER_I++) += 1+1", false, false},
		{"folded method reads once", "1", "USER_A:(USER_I++) += ABS(1)", false, false},
		{"constant add invalid", "-1", "USER_A:(USER_I++) += 1", true, false},
		{"stable target invalid", "-1", "USER_A:USER_I += 1", true, false},
		{"dynamic add reads twice", "1", "USER_A:(USER_I++) += USER_I", true, false},
		{"dynamic expression reads twice", "1", "USER_A:(USER_I++) += USER_I+1", true, false},
		{"wrong rhs type", "2", `USER_A:(USER_I++) += "bad"`, false, false},
		{"rhs division first", "1", "USER_A:(USER_I++) /= USER_I-1", false, true},
		{"overflow before write", "-1\nUSER_A:1=(-9223372036854775807-1)", "USER_A:(++USER_I) /= USER_I++", false, false},
		{"negative divisor", "-1", "USER_A:(++USER_I) /= USER_I++", true, false},
		{"division write", "1", "USER_A:(USER_I++) /= 2", true, false},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(tc.name+"/"+engine, func(t *testing.T) {
				source := "@MAIN\n#DIM USER_A,2\n#DIM USER_I\nUSER_I=" + tc.setup + "\n" + tc.assignment + "\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				line := 5 + strings.Count(tc.setup, "\n")
				bounds := 0
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code == "ERA138" && diagnostic.Line == line {
						bounds++
					}
				}
				if (bounds == 1) != tc.bounds || bounds > 1 || hasDiagnostic(result, "ERA146", line) != tc.division {
					t.Fatalf("diagnostics: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestCompoundArrayConstantVariable(t *testing.T) {
	source := "@MAIN\n#DIM USER_A,2\n#DIM USER_I\n#DIM CONST USER_C=1\nUSER_I=1\nUSER_A:(USER_I++) += USER_C\nRETURN\n"
	result := analyzeSource(t, source, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
	if hasDiagnostic(result, "ERA138", 6) {
		t.Fatalf("diagnostics: %+v", result.Diagnostics)
	}
}
