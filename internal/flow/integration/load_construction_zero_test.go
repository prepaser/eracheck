package integration

import (
	"fmt"

	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestLoadConstructionZeroUsesInitialValue(t *testing.T) {
	for _, tc := range []struct {
		name, reduction, mode string
		wantLine              int
	}{
		{"load fails", "YES", "1/(++USER_X-1)", 8},
		{"load succeeds", "YES", "1/(++USER_X)", 11},
		{"runtime mode", "NO", "1/(++USER_X-1)", 14},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := fmt.Sprintf("@MAIN\n#DIM USER_A,3\n#DIM USER_X\n#DIM USER_Z\nUSER_X=1\nUSER_Z=0\nSKIPDISP 0\nPRINTV GETNUM(USER_A,\"key\",%s)\nIF USER_X==1\nSKIPDISP 0\nPRINTV 1/USER_Z\nENDIF\nIF USER_X==2\nPRINTV 1/USER_Z\nENDIF\nRETURN\n", tc.mode)
			result := analyzeWithFile(t, "emuera.config", "Reduce argument on load:"+tc.reduction+"\n", source, 0o600, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
			lines := diagnosticLines(result.Diagnostics, "ERA146")
			if len(lines) != 1 || lines[0] != tc.wantLine {
				t.Fatalf("division lines = %v, want [%d]; diagnostics: %+v", lines, tc.wantLine, result.Diagnostics)
			}
		})
	}
	for _, profile := range []string{"common", "emuera-1824"} {
		t.Run(profile, func(t *testing.T) {
			result := analyzeWithFile(t, "emuera.config", "Reduce argument on load:YES\n", "@MAIN\n#DIM USER_A,3\n#DIM USER_X\nUSER_X=1\nPRINTV GETNUM(USER_A,\"key\",1/(++USER_X-1))\nRETURN\n", 0o600, model.Config{Engine: profile, World: "closed", AnalysisLevel: "full"})
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA146" && diagnostic.Line == 5 {
					t.Fatalf("unexpected load-time error: %+v", diagnostic)
				}
			}
		})
	}
}
