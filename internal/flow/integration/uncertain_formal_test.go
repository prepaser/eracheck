package integration

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestUncertainPrivateFormalDoesNotProveMissingArgument(t *testing.T) {
	for _, engine := range []string{"emuera-em", "emuera-1824", "common"} {
		for _, level := range []string{"light", "medium", "full"} {
			for _, tc := range []struct {
				name, decl, formal  string
				missing, nonprivate bool
			}{
				{"unknown initializer", "#DIM USER_C=GETDEFCOLOR()", "USER_C=1", false, false},
				{"known initializer", "#DIM USER_C=0", "USER_C=1", false, false},
				{"invalid global default", "", "FLAG:0=1", false, true},
				{"required global", "", "FLAG:0", true, false},
			} {
				t.Run(engine+"/"+level+"/"+tc.name, func(t *testing.T) {
					source := "@MAIN\nCALL USER_FN,0\nRETURN\n@USER_FN(ARG:0=1," + tc.formal + ")\n" + tc.decl + "\nRETURN\n"
					result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: level})
					if got := hasDiagnostic(result, "ERA174", 2); got != tc.missing {
						t.Errorf("ERA174=%v diagnostics=%+v", got, result.Diagnostics)
					}
					if got := hasDiagnostic(result, "ERA176", 4); got != tc.nonprivate {
						t.Errorf("ERA176=%v diagnostics=%+v", got, result.Diagnostics)
					}
				})
			}
		}
	}
}
