package integration

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestFormFailureRequiresEveryTarget(t *testing.T) {
	for _, tc := range []struct {
		command, expression string
		line                int
	}{
		{"CALLFORM", "1/USER_N", 11},
		{"TRYCALLFORM", "1/USER_N", 11},
		{"CALLFORM", "1", 13},
	} {
		source := "@MAIN\n#DIM USER_C\n#DIM USER_Z\nUSER_Z=0\nSKIPDISP 0\nIF RAND:2\nUSER_C=0\nELSE\nUSER_C=1\nENDIF\n" + tc.command + " %(USER_C ? \"USER_F\" # \"USER_G\")%,USER_Z\nUSER_Z=0\nPRINTV 1/USER_Z\nRETURN\n@USER_F(USER_N)\n#DIM USER_N\n#DIM USER_M\nUSER_M=1/USER_N\nRETURN\n@USER_G(USER_N)\n#DIM USER_N\n#DIM USER_M\nUSER_M=" + tc.expression + "\nRETURN\n"
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full", Proofs: true})
			if !hasDiagnostic(result, "ERA146", tc.line) || hasDiagnostic(result, "ERA146", 24-tc.line) {
				t.Errorf("%s %s %s: %+v", engine, tc.command, tc.expression, result.Diagnostics)
			}
		}
	}
}
