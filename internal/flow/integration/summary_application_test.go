package integration

import (
	"path/filepath"
	"strings"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestAnalyzeReadOnlyRefArraySummaryApplication(t *testing.T) {
	for _, test := range []struct {
		name, header, declaration, write, condition string
		want                                        bool
	}{
		{name: "exact", header: "@MAIN(ARG)", declaration: "#DIM ARR,3", write: "ARR:1 = 7", condition: "F(ARR) != 7", want: true},
		{name: "nested", header: "@MAIN(ARG)", declaration: "#DIM ARR,3", write: "ARR:1 = 7", condition: "1 + F(ARR) != 8", want: true},
		{name: "partial", header: "@MAIN(ARG)", declaration: "#DIM ARR,3", write: "IF ARG\nARR:1 = 7\nENDIF", condition: "F(ARR) != 7"},
		{name: "dynamic index", header: "@MAIN(ARG)", declaration: "#DIM ARR,3", write: "ARR:ARG = 7", condition: "F(ARR) != 7"},
		{name: "alias", header: "@MAIN(ARG,ARR)", declaration: "#DIM REF ARR,0", write: "ARR:1 = 7", condition: "F(ARR) != 7"},
		{name: "dynamic call", header: "@MAIN(ARG,ARGS)", declaration: "#DIM ARR,3", write: "ARR:1 = 7\nCALLFORM %ARGS%", condition: "F(ARR) != 7"},
	} {
		t.Run(test.name, func(t *testing.T) {
			prefix := test.header + "\n" + test.declaration + "\n" + test.write + "\n"
			line := strings.Count(prefix, "\n") + 1
			source := prefix + "IF " + test.condition + "\nPRINTL body\nENDIF\n@F(USER_REF)\n#FUNCTION\n#DIM REF USER_REF,0\nRETURNF USER_REF:1\n@OTHER\n#DIM ARR,1\nRETURN\n"
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o644)
			result, err := AnalyzeWithOptions(root, model.Config{Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			assertNoUnexpectedErrors(t, result)
			found := false
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA200" && diagnostic.Line == line {
					found = true
					if diagnostic.Proof == nil {
						t.Fatal("missing REF condition proof")
					}
				}
			}
			if found != test.want {
				t.Fatalf("REF condition reported=%v want=%v: %+v", found, test.want, result.Diagnostics)
			}
		})
	}
}
