package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestRawCallUnknownReturnPreservesUnrelatedFact(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, test := range []struct {
			name, body string
			want       bool
		}{
			{"unrelated write", "USER_G=1", true},
			{"overlapping write", "USER_Z=1", false},
		} {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n#DIM USER_Z\n"), 0o600)
				source := "@MAIN\n#DIMS USER_S\nUSER_Z=0\nUSER_S = {USER_F()}\nPRINTV 1/USER_Z\nRETURN\n@USER_F()\n#FUNCTION\n" + test.body + "\nRETURNF RAND:2\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil || hasDiagnostic(result, "ERA146", 5) != test.want {
					t.Fatalf("raw call preservation: %v, %+v", err, result.Diagnostics)
				}
			})
		}
	}
}
