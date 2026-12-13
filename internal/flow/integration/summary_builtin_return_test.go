package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestBuiltinReturnPreservesUnrelatedFact(t *testing.T) {
	for _, expression := range []string{"ABS(1)", "SIGN(1)", "GETBIT(1,0)"} {
		for _, local := range []bool{false, true} {
			t.Run(expression, func(t *testing.T) {
				root := t.TempDir()
				if local {
					mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_UNUSED\n"), 0o600)
				} else {
					mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_Z\n"), 0o600)
				}
				declaration := ""
				if local {
					declaration = "#DIM USER_Z\n"
				}
				source := "@MAIN\n#DIM USER_N\n" + declaration + "USER_Z=0\nUSER_N=USER_F()\nPRINTV 1/USER_Z\nRETURN\n@USER_F()\n#FUNCTION\nRETURNF " + expression + "\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
				line := 5
				if local {
					line++
				}
				if err != nil || !hasDiagnostic(result, "ERA146", line) {
					t.Fatalf("builtin return lost caller fact: %v, %+v", err, result.Diagnostics)
				}
			})
		}
	}
}
