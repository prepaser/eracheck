package integration

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestSummaryPreservesExactNamePolicy(t *testing.T) {
	for _, test := range []struct {
		name, source string
		line         int
		want         bool
	}{
		{"ref", "@MAIN\n#DIM arr,3\narr:1 = 0\nPRINTV 1 / F(arr)\nRETURN\n@F(USER_INPUT)\n#FUNCTION\n#DIM REF USER_INPUT\nRETURNF USER_INPUT:1\n", 4, true},
		{"ref-nonzero", "@MAIN\n#DIM arr,3\narr:1 = 1\nPRINTV 1 / F(arr)\nRETURN\n@F(USER_INPUT)\n#FUNCTION\n#DIM REF USER_INPUT\nRETURNF USER_INPUT:1\n", 4, false},
		{"return", "@MAIN\n#DIM USER_R\nUSER_R=1/f(0)\nRETURN\n@f(ARG=1)\n#FUNCTION\nRETURNF ARG\n", 3, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			for name, source := range map[string]string{"emuera.config": "Ignore case:NO\nDo not ignore case for functions and attributes:YES\n", "main.ERB": test.source} {
				if err := os.WriteFile(filepath.Join(root, name), []byte(source), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em"})
			if err != nil {
				t.Fatal(err)
			}
			if got := hasDiagnostic(result, "ERA146", test.line); got != test.want {
				t.Fatalf("zero-divisor proof = %t, want %t: %#v", got, test.want, result.Diagnostics)
			}
		})
	}
}

func TestRefBranchPreservesRuntimeProfile(t *testing.T) {
	const source = "@MAIN(ARG)\n#DIM TABLE,2\nTABLE:0=7\nIF F(TABLE,0) != 7\nPRINTL body\nENDIF\n@F(USER_A,ARG)\n#FUNCTION\n#DIM REF USER_A,0\nIF ARG==0\nRETURNF USER_A:0\nELSE\nRETURNF USER_A:1\nENDIF\n"
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		t.Run(engine, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, "main.ERB"), []byte(source), 0o600); err != nil {
				t.Fatal(err)
			}
			result, err := AnalyzeWithOptions(root, model.Config{Engine: engine})
			if err != nil {
				t.Fatal(err)
			}
			if !hasDiagnostic(result, "ERA200", 4) {
				t.Fatalf("missing branch proof: %#v", result.Diagnostics)
			}
			changed := strings.Replace(source, "TABLE:0=7\n", "TABLE:0=7\nTABLE:0=8\n", 1)
			if err := os.WriteFile(filepath.Join(root, "main.ERB"), []byte(changed), 0o600); err != nil {
				t.Fatal(err)
			}
			result, err = AnalyzeWithOptions(root, model.Config{Engine: engine})
			if err != nil {
				t.Fatal(err)
			}
			foundTrue := false
			for _, diagnostic := range result.Diagnostics {
				foundTrue = foundTrue || diagnostic.Code == "ERA200" && diagnostic.Line == 5 && strings.Contains(diagnostic.Message, "provably true")
			}
			if !foundTrue {
				t.Fatalf("updated branch fact not used: %#v", result.Diagnostics)
			}
		})
	}
}
