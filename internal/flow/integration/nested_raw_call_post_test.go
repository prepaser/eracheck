package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestNestedRawCallPost(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, test := range []struct {
			name, body, condition string
			want                  bool
		}{
			{"raw", "USER_S = {USER_F()}", "USER_G==1", true},
			{"numeric", "USER_N=USER_F()", "USER_G==1", true},
			{"dead", "IF 0\nUSER_S = {USER_F()}\nENDIF", "USER_G==0", true},
			{"not executed", "IF 0\nUSER_S = {USER_F()}\nENDIF", "USER_G==1", false},
		} {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
				source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nUSER_G=0\nCALL USER_H\nIF " + test.condition + "\nPRINTV 1/USER_Z\nENDIF\nRETURN\n@USER_H\n#DIMS USER_S\n#DIM USER_N\n" + test.body + "\nRETURN\n@USER_F()\n#FUNCTION\nUSER_G=1\nRETURNF 1\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil || hasDiagnostic(result, "ERA146", 7) != test.want {
					t.Fatalf("nested call post: %v, %+v", err, result.Diagnostics)
				}
			})
		}
	}
}
