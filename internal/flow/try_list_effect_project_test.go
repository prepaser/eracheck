package flow

import (
	"fmt"
	"testing"
)

func TestTryFunctionListsInvalidateCallerFacts(t *testing.T) {
	for _, command := range []string{"TRYCALLLIST", "TRYJUMPLIST"} {
		for _, wrapper := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/wrapper=%t", command, wrapper), func(t *testing.T) {
				call := command + "\nFUNC TOUCH\nENDFUNC\n"
				source := "@MAIN\nVALUE = 0\n" + call + "IF VALUE == 0\nPRINTL maybe\nENDIF\nRETURN\n"
				if wrapper {
					source = "@MAIN\nVALUE = 0\nCALL WRAPPER\nIF VALUE == 0\nPRINTL maybe\nENDIF\nRETURN\n@WRAPPER\n" + call + "RETURN\n"
				}
				source += "@TOUCH\nVALUE = 1\nRETURN\n"
				result, _ := analyzeAuditFiles(t, map[string][]byte{
					testMainFile: []byte(source), "global.ERH": []byte("#DIM GLOBAL VALUE\n"),
				})
				era200 := 0
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code != "ERA200" {
						t.Fatalf("optional candidate call retained stale facts: %+v", result.Diagnostics)
					}
					era200++
					if command == "TRYJUMPLIST" {
						wantLine := 6
						if wrapper {
							wantLine = 12
						}
						if diagnostic.Line != wantLine {
							t.Fatalf("unexpected TRYJUMPLIST dead tail: %+v", result.Diagnostics)
						}
					}
				}
				if command == "TRYCALLLIST" && era200 != 0 || command == "TRYJUMPLIST" && era200 != 1 {
					t.Fatalf("unexpected optional candidate diagnostics: %+v", result.Diagnostics)
				}
			})
		}
	}
}
