package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestStaticPrivateReentry(t *testing.T) {
	for _, tc := range []struct {
		name, modifier, child, call, helper string
		fault                               bool
	}{
		{"static safe", "", "1", "USER_F,1", "", false},
		{"static zero", "", "0", "USER_F,1", "", true},
		{"dynamic caller", "DYNAMIC ", "1", "USER_F,1", "", true},
		{"indirect reentry", "", "1", "HELP", "@HELP\nCALL USER_F,1\nRETURN\n", false},
		{"unrelated call", "", "1", "HELP", "@HELP\nRETURN\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\nCALL USER_F,0\nRETURN\n@USER_F(ARG)\n#DIM " + tc.modifier + "USER_G\nIF ARG==0\nUSER_G=0\nCALL " + tc.call + "\nPRINTV 1/USER_G\nRETURN\nENDIF\nUSER_G=" + tc.child + "\nRETURN\n" + tc.helper
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			if got := hasDiagnostic(result, "ERA146", 9); got != tc.fault {
				t.Fatalf("fault=%t, want %t: %+v", got, tc.fault, result.Diagnostics)
			}
		})
	}
}
