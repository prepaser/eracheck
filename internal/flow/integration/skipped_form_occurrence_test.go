package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestRepeatedSkippedFormattedCallsPreserveFact(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, test := range []struct {
			name, second, body string
			want               bool
		}{
			{"both skipped", "SKIPDISP 1", "USER_Z=1\nRETURNF 1", true},
			{"faulting skipped", "SKIPDISP 1", "#DIM USER_A,3\n#DIM USER_I\nUSER_I=99\nRETURNF USER_A:USER_I", true},
			{"second evaluated", "SKIPDISP 0", "USER_Z=1\nRETURNF 1", false},
		} {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_Z\n"), 0o600)
				source := "@MAIN\nUSER_Z=0\nSKIPDISP 1\nPRINTFORM {USER_F()}\n" + test.second + "\nPRINTFORM {USER_F()}\nSKIPDISP 0\nPRINTV 1/USER_Z\nRETURN\n@USER_F()\n#FUNCTION\n" + test.body + "\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full", Proofs: true})
				if err != nil || hasDiagnostic(result, "ERA146", 8) != test.want {
					t.Fatalf("following division = %v: %v, %+v", test.want, err, result.Diagnostics)
				}
			})
		}
	}
}
