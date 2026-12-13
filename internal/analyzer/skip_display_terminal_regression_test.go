package analyzer

import (
	"strings"
	"testing"
)

func TestSkippedDisplayAfterTerminalCall(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, test := range []struct {
			name, actual, declaration, suffix string
			want                              bool
		}{
			{"fault", "0", "#DIM USER_N", "", true},
			{"return", "1", "#DIM USER_N", "", false},
			{"string target", "0", "#DIMS USER_N", "", false},
			{"nested call", "0", "#DIM USER_N", "+0", false},
		} {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				source := "@MAIN\n" + test.declaration + "\nUSER_Z=0\nSKIPDISP 1\nIF RAND:2\nUSER_N=USER_F(" + test.actual + ")" + test.suffix + "\nSKIPDISP 0\nENDIF\nPRINTFORM {USER_G()}\nSKIPDISP 0\nPRINTV 1/USER_Z\nRETURN\n@USER_F(USER_I)\n#FUNCTION\n#DIM USER_I\nRETURNF 1/USER_I\n@USER_G()\n#FUNCTION\nUSER_Z=1\nRETURNF 1\n"
				result := analyzeFixture(t, map[string]string{"vars.erh": "#DIM USER_Z\n", "main.erb": source}, Options{Engine: engine, World: "closed", AnalysisLevel: "full"})
				found := false
				for _, issue := range result.Diagnostics {
					found = found || issue.Code == "ERA146" && issue.Line == 11 && strings.HasSuffix(issue.File, "main.erb")
				}
				if found != test.want {
					t.Fatalf("zero divisor = %t, want %t: %+v", found, test.want, result.Diagnostics)
				}
			})
		}
	}
}
