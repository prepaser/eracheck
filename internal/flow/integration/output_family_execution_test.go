package integration

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

func TestOutputFamilyCallEvaluation(t *testing.T) {
	var commands []string
	for _, spec := range contracts.BuiltinSpecs() {
		execution := contracts.ExecutionFor(spec.Name)
		if execution.DebugOnly || execution.Operation != contracts.OpPrintValue && execution.Operation != contracts.OpPrintForm {
			continue
		}
		commands = append(commands, spec.Name)
	}
	if len(commands) == 0 {
		t.Fatal("no registered output commands")
	}
	for _, command := range commands {
		spec, ok := contracts.BuiltinView(command)
		if !ok {
			t.Fatalf("missing builtin %s", command)
		}
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			if !contracts.BuiltinSemanticsAvailableForCommand(spec, engine) {
				continue
			}
			for _, tc := range []struct {
				name             string
				zero, skip, lazy bool
			}{
				{"failure", true, false, false},
				{"safe", false, false, false},
				{"skip", true, true, false},
				{"lazy", true, false, true},
			} {
				t.Run(command+"/"+engine+"/"+tc.name, func(t *testing.T) {
					root := t.TempDir()
					mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
					expression := "USER_F()"
					if tc.lazy {
						expression = "0?USER_F()#1"
					}
					if contracts.ExecutionFor(command).Operation == contracts.OpPrintForm {
						expression = "{" + expression + "}"
					}
					value := 1
					if tc.zero {
						value = 0
					}
					source := fmt.Sprintf("@MAIN\n#DIM USER_Z\nSKIPDISP %d\nUSER_G=%d\n%s %s\nSKIPDISP 0\nUSER_Z=0\nPRINTV 1/USER_Z\nRETURN\n@USER_F\n#FUNCTION\nRETURNF 1/USER_G\n", boolInt(tc.skip), value, command, expression)
					mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
					result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
					if err != nil {
						t.Fatal(err)
					}
					want := 8
					if tc.zero && !tc.skip && !tc.lazy {
						want = 5
					}
					var lines []int
					for _, diagnostic := range result.Diagnostics {
						if diagnostic.Code == "ERA146" {
							lines = append(lines, diagnostic.Line)
						}
					}
					if len(lines) != 1 || lines[0] != want {
						t.Fatalf("ERA146 lines %v, want [%d]: %+v", lines, want, result.Diagnostics)
					}
				})
			}
		}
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
				var lines []int
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code == "ERA146" {
						lines = append(lines, diagnostic.Line)
					}
				}
				if len(lines) != 1 || lines[0] != tc.want {
					t.Fatalf("ERA146 lines %v, want [%d]: %+v", lines, tc.want, result.Diagnostics)
				}
			})
		}
	}
}
