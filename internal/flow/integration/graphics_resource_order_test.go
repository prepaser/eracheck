package integration

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestSpriteArgumentResourceMutationPrecedesRangeValidation(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       bool
	}{
		{"creates sprite", `SPRITECREATE "asset", 0` + "\n", false},
		{"only returns name", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_N\nUSER_N=GCREATE(0, 1, 1)\nUSER_N=SPRITEDISPOSE(\"asset\")\nUSER_N=SPRITECREATE(USER_NAME(), 0, 2147483648, 0, 1, 1)\nRETURN\n@USER_NAME()\n#FUNCTIONS\n" + tc.body + "RETURNF \"asset\"\n"
			result := analyzeSource(t, source, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
			if got := hasDiagnostic(result, "ERA178", 5); got != tc.want {
				t.Fatalf("ERA178 = %v, want %v: %+v", got, tc.want, result.Diagnostics)
			}
		})
	}
}
