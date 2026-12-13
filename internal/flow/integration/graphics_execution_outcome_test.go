package integration

import (
	"fmt"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestGraphicsCreateFailureStopsContinuation(t *testing.T) {
	for _, test := range []struct {
		name, setup, call string
		failure           bool
	}{
		{"invalid width", `GDISPOSE 0`, `GCREATE 0,0,1`, true},
		{"invalid height", `GDISPOSE 0`, `GCREATE 0,1,0`, true},
		{"valid dimensions", `GDISPOSE 0`, `GCREATE 0,1,1`, false},
		{"already created", "GDISPOSE 0\nGCREATE 0,1,1", `GCREATE 0,0,1`, false},
	} {
		for _, expression := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/expression=%t", test.name, expression), func(t *testing.T) {
				call := test.call
				if expression {
					name, args, _ := strings.Cut(call, " ")
					call = "USER_R=" + name + "(" + args + ")"
				}
				source := "@MAIN\n#DIM USER_R\n#DIM USER_Z\nSKIPDISP 0\n" + test.setup + "\n" + call + "\nUSER_Z=0\nPRINTV 1/USER_Z\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
				callLine := 6 + strings.Count(test.setup, "\n")
				if hasDiagnostic(result, "ERA178", callLine) != test.failure || hasDiagnostic(result, "ERA146", callLine+2) == test.failure {
					t.Fatalf("unexpected graphics execution: %+v", result.Diagnostics)
				}
			})
		}
	}
}
