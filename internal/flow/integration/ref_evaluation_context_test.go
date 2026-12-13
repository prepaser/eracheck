package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"path/filepath"
	"strings"
	"testing"
)

func TestRefSummaryStatementEvaluationContext(t *testing.T) {
	for _, test := range []struct {
		name, setup, statement, code string
		want                         bool
	}{
		{"condition", "ARR:1 = 0", "IF F(ARR) == 0\nPRINTL body\nENDIF", "ERA200", true},
		{"division", "ARR:1 = 0", "RETURN 0, 1 / F(ARR)", "ERA146", true},
		{"earlier-argument", "ARR:1 = 0", "RETURN MUTATE(), 1 / F(ARR)", "ERA146", false},
		{"target-index", "ARR:1 = 0", "USER_N:MUTATE() = 1 / F(ARR)", "ERA146", false},
		{"index", "ARR:1 = 9", "USER_N:F(ARR) = 0", "ERA138", true},
		{"index-sibling", "ARR:1 = 9", "USER_N:(MUTATE() + F(ARR)) = 0", "ERA138", false},
		{"character", "DELALLCHARA\nARR:1 = 0", "ADDCOPYCHARA F(ARR)", "ERA156", true},
		{"raw", "ARR:1 = 0", "PRINTL 1 / F(ARR)", "ERA146", false},
		{"debug", "ARR:1 = 0", "DEBUGPRINTFORM {1 / F(ARR)}", "ERA146", false},
		{"short-circuit", "ARR:1 = 0", "USER_N = 0 && (1 / F(ARR))", "ERA146", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			prefix := "@MAIN\n#DIM USER_N,3\n" + test.setup + "\n"
			line := strings.Count(prefix, "\n") + 1
			source := prefix + test.statement + "\n@F(USER_INPUT)\n#FUNCTION\n#DIM REF USER_INPUT\nRETURNF USER_INPUT:1\n@MUTATE\n#FUNCTION\nARR:1 = 1\nRETURNF 0\n"
			mustWriteFile(t, filepath.Join(root, testGlobalFile), []byte("#DIM GLOBAL ARR,3\n"), 0o644)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o644)
			result, err := AnalyzeWithOptions(root, model.Config{Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			assertNoUnexpectedErrors(t, result, "ERA138", "ERA146", "ERA156")
			found := false
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Line == line && diagnostic.Code == test.code {
					found = true
				}
			}
			if found != test.want {
				t.Fatalf("%s on line %d = %v, want %v: %+v", test.code, line, found, test.want, result.Diagnostics)
			}
		})
	}
}
