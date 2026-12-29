package integration

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestSourceLineSnapshotFollowsSIFPath(t *testing.T) {
	for _, test := range []struct {
		sif, condition string
		fault          bool
	}{
		{"0", "6", false}, {"0", "0", true}, {"1", "6", true}, {"1", "0", false}, {"RAND(2)", "0", true},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(engine+"/"+test.sif+"/"+test.condition, func(t *testing.T) {
				source := "@MAIN\n#DIM USER_N\n#DIM USER_R\nUSER_N=0\nSIF " + test.sif + "\nUSER_N=__LINE__\nIF USER_N==" + test.condition + "\nUSER_R=1/0\nENDIF\nRETURN\n"
				result := analyzeWithFile(t, "emuera.config", "Reduce argument on load:NO\nReduceArgumentOnLoad:NO\n", source, 0o600, model.Config{Engine: engine, AnalysisLevel: "full", Debug: true})
				if got := hasDiagnostic(result, "ERA146", 8); got != test.fault {
					t.Fatalf("fault=%t, want %t: %+v", got, test.fault, result.Diagnostics)
				}
			})
		}
	}
}
