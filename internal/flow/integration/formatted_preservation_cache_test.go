package integration

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestRepeatedFormattedArrayPreservesOnlyCurrentValue(t *testing.T) {
	for _, test := range []struct {
		name, change string
		want         bool
	}{
		{"zero", "USER_A:0=0", true},
		{"nonzero", "USER_A:0=1", false},
		{"conditional", "IF RAND:2\nUSER_A:0=0\nENDIF", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_A,2\nSKIPDISP 0\nUSER_A:0=1\nPRINTFORM {USER_A:0,1}\nPRINTFORM {USER_A:0,1}\n" + test.change + "\nPRINTFORM {USER_A:0,1}\nPRINTV 1/USER_A:0\nRETURN\n"
			result := analyzeSource(t, source, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
			found := false
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA146" {
					found = true
				}
			}
			if found != test.want {
				t.Fatalf("zero-divisor diagnosis = %t, want %t: %+v", found, test.want, result.Diagnostics)
			}
		})
	}
}
