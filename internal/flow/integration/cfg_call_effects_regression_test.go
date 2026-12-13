package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"path/filepath"
	"strings"
	"testing"
)

func TestControlCallStateDoesNotPreserveStaleFacts(t *testing.T) {
	tests := []struct {
		name, source string
	}{
		{
			name: "formatted return resource",
			source: `@CHECK
MAP_RELEASE "x"
RETURNFORM {MAP_CREATE("x")}
@MAIN
CALL CHECK
IF MAP_EXIST("x") == 0
PRINTL guarded
ENDIF
RETURN
`,
		},
		{
			name: "conditional formatted resource",
			source: `@CHECK
MAP_RELEASE "x"
RETURNFORM {FLAG ? MAP_CREATE("x") # 0}
@MAIN
CALL CHECK
IF MAP_EXIST("x") == 0
PRINTL guarded
ENDIF
RETURN
`,
		},
		{
			name: "empty for counter",
			source: `@MAIN
#DIM USER_I
USER_I = 99
FOR USER_I,0,0
NEXT
IF USER_I == 99
PRINTL guarded
ENDIF
RETURN
`,
		},
		{
			name: "empty array counter",
			source: `@MAIN
#DIM USER_A,2
USER_A:0 = 99
FOR USER_A:0,0,0
NEXT
IF USER_A:0 == 99
PRINTL guarded
ENDIF
RETURN
`,
		},
		{
			name: "empty repeat counter",
			source: `@MAIN
COUNT = 99
REPEAT 0
REND
IF COUNT == 99
PRINTL guarded
ENDIF
RETURN
`,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for _, level := range []string{"medium", "heavy", "full"} {
				t.Run(level, func(t *testing.T) {
					root := t.TempDir()
					source := strings.TrimSuffix(test.source, "RETURN\n") + "RESULT=0\nIF RESULT == 0\nPRINTL control\nENDIF\nRETURN\n"
					mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
					result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, AnalysisLevel: level})
					if err != nil {
						t.Fatal(err)
					}
					assertNoUnexpectedErrors(t, result)
					conditionLine := strings.Count(test.source[:strings.Index(test.source, "IF ")], "\n") + 1
					for _, diagnostic := range result.Diagnostics {
						if diagnostic.Code == "ERA200" && diagnostic.Line == conditionLine && (test.name == "conditional formatted resource" || strings.Contains(diagnostic.Message, "provably true")) {
							t.Fatalf("stale control state at line %d: %+v", diagnostic.Line, result.Diagnostics)
						}
					}
					controlLine := strings.Count(source[:strings.LastIndex(source, "IF RESULT == 0")], "\n") + 1
					if !hasDiagnostic(result, "ERA200", controlLine) {
						t.Fatalf("constant-condition control was not certified: %+v", result.Diagnostics)
					}
				})
			}
		})
	}
}

func TestConditionalFormattedCallKeepsPreconditionDiagnostics(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(`@CHECK
GDISPOSE 0
RETURNFORM {FLAG ? GCREATE(0, 0, 1) # 0}
@MAIN
CALL CHECK
RETURN
`), 0o600)
	for _, level := range []string{"medium", "full"} {
		t.Run(level, func(t *testing.T) {
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, AnalysisLevel: level})
			if err != nil {
				t.Fatal(err)
			}
			if !hasDiagnostic(result, "ERA178", 3) {
				t.Fatalf("conditional invalid GCREATE lost ERA178: %+v", result.Diagnostics)
			}
		})
	}
}
