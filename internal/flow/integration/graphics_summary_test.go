package integration

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestGraphicsSummaryArgumentCompletion(t *testing.T) {
	for _, selector := range []string{"0", "ABS(0)", "RAND(1)", "RAND(2)", "RAND(2)*0"} {
		for _, outcome := range []struct {
			name, body, code, message string
		}{
			{"nonreturning", "THROW halt", "ERA200", "unreachable region"},
			{"returning", "RETURNF 0", "ERA146", ""},
			{"writing", "USER_X=1\nRETURNF 0", "", ""},
		} {
			t.Run(selector+"/"+outcome.name, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "globals.erh"), []byte("#DIM USER_X\n"), 0o600)
				mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("TextDrawingMode:TEXTRENDERER\n"), 0o600)
				source := "@MAIN\n#DIM USER_R\nUSER_X=0\nUSER_R=GCREATE(0,10,10)\nUSER_R=GCREATE(1,10,10)\nUSER_R=STEP_A()\nPRINTV 1/USER_X\nRETURN\n@STEP_A()\n#FUNCTION\nRETURNF GCLEAR(" + selector + ", SIDE_A())\n@SIDE_A()\n#FUNCTION\n" + outcome.body + "\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
					result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, AnalysisLevel: "full", Proofs: true})
					if err != nil {
						t.Fatal(err)
					}
					found := false
					for _, d := range result.Diagnostics {
						if d.Code != "ERA146" && d.Code != "ERA200" {
							continue
						}
						if d.Code != outcome.code || d.Line != 7 || !strings.Contains(d.Message, outcome.message) || found {
							t.Fatalf("%s: unexpected diagnostic: %+v", engine, result.Diagnostics)
						}
						found = true
					}
					if found != (outcome.code != "") {
						t.Fatalf("%s: expected %s at line 7: %+v", engine, outcome.code, result.Diagnostics)
					}
				}
			})
		}
	}
}
