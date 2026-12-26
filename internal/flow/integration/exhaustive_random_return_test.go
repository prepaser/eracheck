package integration

import (
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestRandomSelectionImplicitReturn(t *testing.T) {
	base := "@USER_PICK\n#FUNCTIONS\nTFLAG:5 = RAND:5\nSELECTCASE TFLAG:5\nCASE 0\nRETURNF \"a\"\nCASE 1 TO 2\nRETURNF \"b\"\nCASE 3, 4\nRETURNF \"c\"\nENDSELECT\n"
	cases := []struct {
		name, src string
		want      bool
	}{
		{"covered", base, false},
		{"missing", strings.Replace(base, "CASE 3, 4", "CASE 3", 1), true},
		{"case body falls through", strings.Replace(base, "RETURNF \"a\"", "PRINTL a", 1), true},
		{"zero bound", strings.Replace(base, "RAND:5", "RAND:0", 1), true},
		{"shadow rand", strings.Replace(base, "#FUNCTIONS", "#FUNCTIONS\n#DIM RAND, 5", 1), true},
		{"different selector", strings.Replace(base, "SELECTCASE TFLAG:5", "SELECTCASE TFLAG:4", 1), true},
	}
	changed := strings.Replace(base, "SELECTCASE TFLAG:5", "TFLAG:5 = 9\nSELECTCASE TFLAG:5", 1)
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		t.Run(engine+"/selector changed", func(t *testing.T) {
			r := analyzeSource(t, changed, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
			if !hasDiagnostic(r, "ERA162", 1) || hasDiagnostic(r, "ERA163", 1) {
				t.Fatalf("expected every path to return implicitly: %+v", r.Diagnostics)
			}
		})
		for _, tc := range cases {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				r := analyzeSource(t, tc.src, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				got := hasDiagnostic(r, "ERA163", 1)
				if got != tc.want {
					t.Fatalf("ERA163=%t, want %t, diagnostics=%+v", got, tc.want, r.Diagnostics)
				}
			})
		}
	}
}
