package integration

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestVarSetRangeOrder(t *testing.T) {
	tests := []struct{ name, command, want string }{
		{"multidimensional", "VARSET USER_B:0:0,1,-1,9", ""},
		{"multidimensional evaluated", "VARSET USER_B:0:0,1,1/USER_Z,9", "ERA146"},
		{"end fails", "VARSET USER_A,1,-1,1/USER_Z", "ERA146"},
		{"value fails", "VARSET USER_A,1/USER_Z,-1,0", "ERA146"},
		{"valid prefix", "VARSET USER_A,1,-1,0", "ERA138"},
		{"index fails", "CVARSET CFLAG,1/USER_Z,1,-1,1", "ERA146"},
		{"start fails", "CVARSET CFLAG,0,1,1/USER_Z,-1", "ERA146"},
		{"start first", "CVARSET CFLAG,0,1,-1,1/USER_Z", "ERA156"},
		{"two negatives", "CVARSET CFLAG,0,1,-1,-1", "ERA156"},
		{"end reached", "CVARSET CFLAG,0,1,0,-1", "ERA156"},
	}
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, tc := range tests {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				source := "@MAIN\n#DIM USER_Z\n#DIM USER_A,3\n#DIM USER_B,2,3\nDELALLCHARA\nADDVOIDCHARA\nUSER_Z=0\n" + tc.command + "\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				var got []string
				for _, d := range result.Diagnostics {
					if d.Line == 8 && (d.Code == "ERA138" || d.Code == "ERA146" || d.Code == "ERA156") {
						got = append(got, d.Code)
					}
				}
				if tc.want == "" && len(got) == 0 || len(got) == 1 && got[0] == tc.want {
					return
				}
				t.Fatalf("want %q, got %v", tc.want, got)
			})
		}
	}
}
