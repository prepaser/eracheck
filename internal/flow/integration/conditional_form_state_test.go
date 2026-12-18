package integration

import (
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestConditionalFormReadOnlyArgumentsPreserveState(t *testing.T) {
	for _, command := range []string{"CALLFORM", "TRYCALLFORM", "TRYCCALLFORM", "CALLFORMF", "TRYCALLFORMF"} {
		for _, paren := range []bool{false, true} {
			for _, tc := range []struct {
				actual string
				fault  int
			}{{"1+USER_Z", 5}, {"USER_Z++", 0}, {"1/USER_Z", 4}} {
				target := `\@ USER_Z ? OTHER # USER_F \@`
				if paren {
					target += "(" + tc.actual + ")"
				} else {
					target += "," + tc.actual
				}
				source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\n" + command + " " + target + "\nPRINTV 1/USER_Z\n"
				if command == "TRYCCALLFORM" {
					source += "CATCH\nPRINTV 1/USER_Z\nENDCATCH\n"
				}
				source += "RETURN\n@USER_F(ARG)\n"
				if strings.HasSuffix(command, "F") {
					source += "#FUNCTION\nRETURNF 1\n"
				} else {
					source += "RETURN\n"
				}
				result := analyzeSource(t, source, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
				for _, line := range []int{4, 5} {
					if got := hasDiagnostic(result, "ERA146", line); got != (line == tc.fault) {
						t.Errorf("%s paren=%v actual=%s: %+v", command, paren, tc.actual, result.Diagnostics)
					}
				}
			}
		}
	}
}
