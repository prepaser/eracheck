package integration

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

func TestOutputFamilyCallEvaluation(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		t.Run(engine, func(t *testing.T) {
			var source strings.Builder
			want := map[int]string{}
			line := 1
			for spec := range contracts.BuiltinViews {
				execution := contracts.ExecutionFor(spec.Name)
				if execution.DebugOnly || execution.Operation != contracts.OpPrintValue && execution.Operation != contracts.OpPrintForm {
					continue
				}
				if !contracts.BuiltinSemanticsAvailableForCommand(spec, engine) {
					continue
				}
				for _, tc := range []struct {
					name        string
					value, skip int
					expr        string
					wantLine    int
				}{
					{"failure", 0, 0, "USER_F()", 5},
					{"safe", 1, 0, "USER_F()", 8},
					{"skip", 0, 1, "USER_F()", 8},
					{"lazy", 0, 0, "0?USER_F()#1", 8},
				} {
					expr := tc.expr
					if execution.Operation == contracts.OpPrintForm {
						expr = "{" + expr + "}"
					}
					fmt.Fprintf(&source, "@CASE_%d\n#DIM USER_Z\nSKIPDISP %d\nUSER_G=%d\n%s %s\nSKIPDISP 0\nUSER_Z=0\nPRINTV 1/USER_Z\nRETURN\n", line, tc.skip, tc.value, spec.Name, expr)
					want[line+tc.wantLine-1] = spec.Name + "/" + tc.name
					line += 9
				}
			}
			if len(want) == 0 {
				t.Fatal("no registered output commands")
			}
			source.WriteString("@USER_F\n#FUNCTION\nRETURNF 1/USER_G\n")
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source.String()), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			for _, line := range diagnosticLines(result.Diagnostics, "ERA146") {
				if _, ok := want[line]; !ok {
					t.Errorf("unexpected ERA146 on line %d", line)
				}
				delete(want, line)
			}
			for line, name := range want {
				t.Errorf("%s: missing ERA146 on line %d", name, line)
			}
		})
	}
}

func TestFormattedCallPaddingEvaluation(t *testing.T) {
	for _, command := range []string{"PRINTFORM", "PRINTFORML", "PRINTFORMC", "PRINTPLAINFORM"} {
		for _, tc := range []struct {
			name  string
			value int
			skip  int
			want  int
		}{
			{"failure", 0, 0, 5},
			{"safe", 1, 0, 8},
			{"skipped", 0, 1, 8},
		} {
			t.Run(command+"/"+tc.name, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
				source := fmt.Sprintf("@MAIN\n#DIM USER_Z\nSKIPDISP %d\nUSER_G=%d\n%s {USER_F(),4}\nSKIPDISP 0\nUSER_Z=0\nPRINTV 1/USER_Z\nRETURN\n@USER_F\n#FUNCTION\nRETURNF 1/USER_G\n", tc.skip, tc.value, command)
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				lines := diagnosticLines(result.Diagnostics, "ERA146")
				if len(lines) != 1 || lines[0] != tc.want {
					t.Fatalf("ERA146 lines %v, want [%d]: %+v", lines, tc.want, result.Diagnostics)
				}
			})
		}
	}
}
