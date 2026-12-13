package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestNestedReferenceArgumentPreservation(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       bool
	}{
		{"unchanged", "", true},
		{"nested writes global", "USER_Z=1\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM GLOBAL USER_Z\n"), 0600)
			source := "@MAIN\n#DIM USER_A,2\nUSER_Z=0\nSKIPDISP 0\nPRINTV USER_F(USER_A,USER_H(1))\nPRINTV 1/USER_Z\nRETURN\n@USER_F(USER_B,USER_Y)\n#FUNCTION\n#DIM REF USER_B\n#DIM USER_Y\nRETURNF 1\n@USER_H(USER_Q)\n#FUNCTION\n#DIM USER_Q\n" + tc.body + "RETURNF USER_Q\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
			r, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
			if err != nil || hasDiagnostic(r, "ERA146", 6) != tc.want {
				t.Fatalf("error=%v, diagnostics=%+v", err, r.Diagnostics)
			}
		})
	}
}
