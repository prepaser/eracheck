package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"path/filepath"
	"testing"
)

func TestReadOnlyRefBranchedReturn(t *testing.T) {
	for _, test := range []struct {
		name, body string
		want       bool
	}{
		{"same", "IF ARG\nRETURNF USER_INPUT:1\nELSE\nRETURNF USER_INPUT:1\nENDIF", true},
		{"formal-slot", "IF ARG:0\nRETURNF USER_INPUT:1\nELSE\nRETURNF USER_INPUT:1\nENDIF", true},
		{"elseif", "IF ARG > 0\nRETURNF USER_INPUT:1\nELSEIF ARG < 0\nRETURNF USER_INPUT:1\nELSE\nRETURNF USER_INPUT:1\nENDIF", true},
		{"different", "IF ARG\nRETURNF USER_INPUT:1\nELSE\nRETURNF USER_INPUT:2\nENDIF", false},
		{"implicit", "IF ARG\nRETURNF USER_INPUT:1\nENDIF", false},
		{"write", "IF ARG\nUSER_INPUT:1 = 0\nRETURNF USER_INPUT:1\nELSE\nRETURNF USER_INPUT:1\nENDIF", false},
		{"ref-condition", "IF USER_INPUT:0\nRETURNF USER_INPUT:1\nELSE\nRETURNF USER_INPUT:1\nENDIF", false},
		{"global-condition", "IF FLAG:0\nRETURNF USER_INPUT:1\nELSE\nRETURNF USER_INPUT:1\nENDIF", false},
		{"call", "IF UNKNOWN()\nRETURNF USER_INPUT:1\nELSE\nRETURNF USER_INPUT:1\nENDIF", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN(ARG)\n#DIM ARR,3\nARR:1 = 7\nIF F(ARR, ARG) != 7\nPRINTL body\nENDIF\n@F(USER_INPUT, ARG)\n#FUNCTION\n#DIM REF USER_INPUT\n" + test.body + "\n"
			if test.name == "call" {
				source += "@UNKNOWN\n#FUNCTION\nRETURNF RAND:2\n"
			}
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o644)
			result, err := AnalyzeWithOptions(root, model.Config{Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			assertNoUnexpectedErrors(t, result)
			found := false
			for _, diagnostic := range result.Diagnostics {
				found = found || diagnostic.Code == "ERA200" && diagnostic.Line == 4 && diagnostic.Proof != nil
			}
			if found != test.want {
				t.Fatalf("REF branch result=%v, want=%v: %+v", found, test.want, result.Diagnostics)
			}
		})
	}
}
