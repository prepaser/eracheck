package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestCommandFunctionBuiltinFallbackPreservesProofs(t *testing.T) {
	for _, engine := range []string{"common", testEngineEM, testEngine1824} {
		for _, test := range []struct {
			name, body, globals string
			zero                bool
			custom              bool
		}{
			{"procedure", "@ABS(ARG)\nRETURN\n@SYSTEM_TITLE\nPRINTV 1/(ABS(1)-1)\nQUIT\n", "", true, false},
			{"procedure-nonzero", "@ABS(ARG)\nRETURN\n@SYSTEM_TITLE\nPRINTV 1/ABS(1)\nQUIT\n", "", false, false},
			{"late-function", "@ABS(ARG)\nRETURN\n#FUNCTION\n@SYSTEM_TITLE\nPRINTV 1/(ABS(1)-1)\nQUIT\n", "", true, false},
			{"method-override", "@ABS(ARG)\n#FUNCTION\nRETURNF 2\n@SYSTEM_TITLE\nPRINTV 1/(ABS(1)-1)\nQUIT\n", "", false, false},
			{"procedure-effect", "@ABS(ARG)\nUSER_X=1\nRETURN\n@SYSTEM_TITLE\nUSER_X=0\nPRINTV ABS(1)\nPRINTV 1/USER_X\nQUIT\n", "#DIM USER_X=0\n", true, false},
			{"method-effect", "@ABS(ARG)\n#FUNCTION\nUSER_X=1\nRETURNF 1\n@SYSTEM_TITLE\nUSER_X=0\nPRINTV ABS(1)\nPRINTV 1/USER_X\nQUIT\n", "#DIM USER_X=0\n", false, false},
			{"metadata-reference", "@GETNUM(ARG)\nRETURN\n@SYSTEM_TITLE\n#DIM USER_ARRAY,2\n#DIM USER_X\nUSER_X=0\nSKIPDISP 0\nPRINTV GETNUM(USER_ARRAY:(++USER_X),\"KEY\")\nPRINTV 1/USER_X\nQUIT\n", "", true, false},
			{"custom-extension", "@ABS(ARG)\nRETURN\n@SYSTEM_TITLE\nPRINTV 1/(ABS(1)-1)\nQUIT\n", "", false, true},
		} {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(test.body), 0600)
				if test.globals != "" {
					mustWriteFile(t, filepath.Join(root, "global.erh"), []byte(test.globals), 0600)
				}
				config := model.Config{Engine: engine, Proofs: true}
				if test.custom {
					config.Builtins = map[string]bool{"ABS": true}
				}
				result, err := AnalyzeWithOptions(root, config)
				if err != nil {
					t.Fatal(err)
				}
				found := false
				for _, d := range result.Diagnostics {
					if d.Code == "ERA102" {
						t.Fatalf("valid builtin call was rejected: %#v", result.Diagnostics)
					}
					if d.Code == "ERA146" && d.Proof != nil {
						found = true
					}
				}
				if found != test.zero {
					t.Fatalf("zero-divisor proof = %t, want %t: %#v", found, test.zero, result.Diagnostics)
				}
			})
		}
	}
}
