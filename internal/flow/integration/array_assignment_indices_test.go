package integration

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestArrayAssignmentIndexOrder(t *testing.T) {
	for _, test := range []struct {
		name, declaration, setup, assignment string
		bounds, division                     bool
	}{
		{"raw text", "2,3", "USER_I=0", "USER_S:(USER_I):(USER_I--)=text", false, false},
		{"raw target", "2,3", "USER_I=1", "USER_S:(++USER_I):0=bonus(15)", true, false},
		{"string expression", "2,3", "USER_I=0", `USER_S:(USER_I):(USER_I--)'= "ok"`, false, false},
		{"two valid indexes", "2,3", "USER_I=0", "USER_A:(USER_I):(USER_I--)=0", false, false},
		{"first index remains valid", "2,3", "USER_I=1", "USER_A:(USER_I):(USER_I++)=0", false, false},
		{"increment invalid", "2", "USER_I=1", "USER_A:(++USER_I)=0", true, false},
		{"post-increment invalid", "2", "USER_I=2", "USER_A:(USER_I++)=0", true, false},
		{"decrement invalid", "2", "USER_I=0", "USER_A:(--USER_I)=0", true, false},
		{"rhs changes index to invalid", "2", "USER_I=1", "USER_A:(USER_I++)=USER_I++", true, false},
		{"rhs changes index to valid", "2", "USER_I=0", "USER_A:(USER_I++)=USER_I++", false, false},
		{"rhs fails first", "2", "USER_I=2", "USER_A:(USER_I++)=1/(USER_I-2)", false, true},
		{"second index invalid", "2,3", "USER_I=1", "USER_A:(USER_I++):(++USER_I)=0", true, false},
		{"second index valid", "2,3", "USER_I=0", "USER_A:(USER_I++):(++USER_I)=0", false, false},
		{"constant second index on read", "2,3", "USER_I=0", "PRINTV USER_A:USER_I:3", true, false},
		{"constant second index on write", "2,3", "USER_I=0", "USER_A:(USER_I++):3=0", true, false},
		{"valid constant second index", "2,3", "USER_I=0", "PRINTV USER_A:USER_I:2", false, false},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(test.name+"/"+engine, func(t *testing.T) {
				source := "@MAIN\n#DIM USER_A," + test.declaration + "\n#DIMS USER_S,2,3\n#DIM USER_I\n" + test.setup + "\n" + test.assignment + "\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if hasDiagnostic(result, "ERA138", 6) != test.bounds || hasDiagnostic(result, "ERA146", 6) != test.division {
					t.Fatalf("diagnostics: %+v", result.Diagnostics)
				}
			})
		}
	}
}
