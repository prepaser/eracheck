package integration

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestIgnoredDeclarationsDoNotShadowSourceFacts(t *testing.T) {
	for _, test := range []struct {
		name, body, declaration string
		fault, warning          int
	}{
		{"increment", "@MAIN\nUSER_C=0\nPRINTV 1/(++USER_C-1)\n#DIM CONST USER_C=ABS(0)\nRETURN\n", "#DIM CONST USER_C=ABS(0)", 3, 4},
		{"nested", "@MAIN\nUSER_C=0\nUSER_S '= TOSTR(++USER_C)\nPRINTV 1/(USER_C-1)\n#DIM USER_C\nRETURN\n", "#DIM USER_C", 4, 5},
		{"nested-global", "@MAIN\nUSER_C=0\nUSER_S '= TOSTR(++USER_C)\nPRINTV 1/(USER_C-1)\n#DIM GLOBAL USER_C\nRETURN\n", "#DIM GLOBAL USER_C", 4, 5},
		{"nested-character", "@MAIN\nUSER_C=0\nUSER_S '= TOSTR(++USER_C)\nPRINTV 1/(USER_C-1)\n#DIM CHARADATA USER_C,2\nRETURN\n", "#DIM CHARADATA USER_C,2", 4, 5},
		{"label", "@MAIN\n$LOCAL_LABEL\n#DIM CONST USER_C=ABS(0)\nUSER_C=0\nPRINTV 1/(++USER_C-1)\nRETURN\n", "#DIM CONST USER_C=ABS(0)", 5, 3},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "global.erh"), []byte("#DIM USER_C=0\n#DIMS USER_S\n"), 0600)
			for _, engine := range []string{"common", testEngineEM, testEngine1824} {
				for _, ignored := range []bool{true, false} {
					body := test.body
					if !ignored {
						body = strings.Replace(body, test.declaration, "; ignored", 1)
					}
					mustWriteFile(t, filepath.Join(root, testMainFile), []byte(body), 0600)
					result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, Proofs: true})
					if err != nil {
						t.Fatal(err)
					}
					if !hasDiagnostic(result, "ERA146", test.fault) || hasDiagnostic(result, "ERA042", test.warning) != ignored {
						t.Fatalf("engine=%s ignored=%v: %#v", engine, ignored, result.Diagnostics)
					}
				}
			}
		})
	}
}
