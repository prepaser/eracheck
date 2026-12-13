package analysis

import "testing"

func TestCommandFunctionDoesNotHideBuiltinExpression(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, test := range []struct {
			name, source, code string
			line               int
		}{
			{"builtin", "@ABS(ARG)\nRETURN\n@MAIN\nPRINTV ABS(1)\nRETURN\n", "", 0},
			{"bad-count", "@ABS(ARG)\nRETURN\n@MAIN\nPRINTV ABS()\nRETURN\n", "ERA178", 4},
			{"bad-type", "@ABS(ARG)\nRETURN\n@MAIN\nPRINTV ABS(\"a\")\nRETURN\n", "ERA178", 4},
			{"command-call", "@ABS(ARG)\nRETURN\n@MAIN\nCALL ABS,1\nRETURN\n", "", 0},
			{"explicit-callf", "@ABS(ARG)\nRETURN\n@MAIN\nCALLF ABS(1)\nRETURN\n", "ERA102", 4},
			{"method", "@ABS(ARG)\n#FUNCTION\nRETURNF ARG\n@MAIN\nPRINTV ABS(1)\nRETURN\n", "", 0},
			{"unknown-procedure", "@USER_PROC(ARG)\nRETURN\n@MAIN\nPRINTV USER_PROC(1)\nRETURN\n", "ERA102", 4},
		} {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				result := analyzeInitialValueFilesForEngine(t, map[string]string{"main.erb": test.source}, engine)
				if test.code != "" && !hasInitialValueCandidate(result, test.code, test.line) {
					t.Fatalf("missing %s at line %d: %#v", test.code, test.line, result.Candidates)
				}
				if test.code == "" {
					for _, candidate := range result.Candidates {
						if candidate.Code == "ERA102" || candidate.Code == "ERA178" {
							t.Fatalf("unexpected expression error: %#v", result.Candidates)
						}
					}
				}
			})
		}
	}
}
