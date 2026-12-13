package integration

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestEvaluatedStringNestedIncrementOrigin(t *testing.T) {
	for _, test := range []struct{ name, argument, denominator string }{
		{"prefix_increment", "++USER_X", "USER_X-1"},
		{"postfix_increment", "USER_X++", "USER_X-1"},
		{"prefix_decrement", "--USER_X", "USER_X+1"},
		{"postfix_decrement", "USER_X--", "USER_X+1"},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(test.name+"/"+engine, func(t *testing.T) {
				root := t.TempDir()
				source := fmt.Sprintf("@MAIN\n#DIM USER_X\n#DIMS USER_S,3\nUSER_X = 0\nUSER_S '= TOSTR(%s) ; note\nPRINTV 1/(%s)\nRETURN\n", test.argument, test.denominator)
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, Proofs: true})
				if err != nil {
					t.Fatal(err)
				}
				assertNoUnexpectedErrors(t, result, "ERA146")
				if !hasDiagnostic(result, "ERA146", 6) {
					t.Fatalf("missing evaluated increment post-state: %+v", result.Diagnostics)
				}
			})
		}
	}
}
