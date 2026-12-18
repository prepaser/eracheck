package integration

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestCallExpressionIdentity(t *testing.T) {
	for _, tc := range []struct {
		call, code string
	}{
		{"CALLFORM F_{1}X(1)", ""},
		{"CALLFORM F_{1}X(MISSING(1))", "ERA177"},
		{"CALL USER_F(USER_F(1))", "ERA102"},
		{"CALL USER_F,USER_F(1)", "ERA102"},
		{"CALLFORM USER_F(USER_F(1))", "ERA102"},
		{"CALLFORM F_{MISSING(1)}X(1)", "ERA177"},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(engine+"/"+tc.call, func(t *testing.T) {
				source := "@MAIN\n" + tc.call + "\nRETURN\n@USER_F(ARG)\nRETURN\n@F_1X(ARG)\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed"})
				for _, d := range result.Diagnostics {
					if d.Line == 2 && (d.Code == "ERA102" || d.Code == "ERA177") && d.Code != tc.code {
						t.Fatalf("unexpected diagnostic: %+v", d)
					}
				}
				if tc.code != "" && !hasDiagnostic(result, tc.code, 2) {
					t.Fatalf("missing %s: %+v", tc.code, result.Diagnostics)
				}
			})
		}
	}
}
