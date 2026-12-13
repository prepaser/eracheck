package integration

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestContextualTerminalCallReportsFirstFailure(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, tc := range []struct {
			name, header, call, definition, setup string
			wantCall, wantTail                    bool
		}{
			{"ordinary", "@MAIN", "CALL USER_F", "@USER_F\n#DIM USER_R\nUSER_R=1/USER_G\nRETURN\n", "0", true, false},
			{"ordinary safe", "@MAIN", "CALL USER_F", "@USER_F\n#DIM USER_R\nUSER_R=1/USER_G\nRETURN\n", "1", false, true},
			{"literal form call", "@MAIN", "CALLFORM USER_F", "@USER_F\n#DIM USER_R\nUSER_R=1/USER_G\nRETURN\n", "0", true, false},
			{"optional present", "@MAIN", "TRYCALL USER_F", "@USER_F\n#DIM USER_R\nUSER_R=1/USER_G\nRETURN\n", "0", true, false},
			{"tail", "@MAIN", "JUMP USER_F", "@USER_F\n#DIM USER_R\nUSER_R=1/USER_G\nRETURN\n", "0", true, false},
			{"optional tail", "@MAIN", "TRYJUMP USER_F", "@USER_F\n#DIM USER_R\nUSER_R=1/USER_G\nRETURN\n", "0", true, false},
			{"form tail", "@MAIN", "JUMPFORM USER_F", "@USER_F\n#DIM USER_R\nUSER_R=1/USER_G\nRETURN\n", "0", true, false},
			{"parameterized caller", "@MAIN(ARG)", "CALL USER_F", "@USER_F\n#DIM USER_R\nUSER_R=1/USER_G\nRETURN\n", "0", true, false},
			{"comma actual", "@MAIN", "CALL USER_F,0", "@USER_F(USER_A)\n#DIM USER_A\n#DIM USER_R\nUSER_R=1/USER_G\nRETURN\n", "0", true, false},
			{"parenthesized actual", "@MAIN", "CALL USER_F(0)", "@USER_F(USER_A)\n#DIM USER_A\n#DIM USER_R\nUSER_R=1/USER_G\nRETURN\n", "0", true, false},
			{"optional with actual", "@MAIN", "TRYCALL USER_F,0", "@USER_F(USER_A)\n#DIM USER_A\n#DIM USER_R\nUSER_R=1/USER_G\nRETURN\n", "0", true, false},
			{"form with actual", "@MAIN", "CALLFORM USER_F,0", "@USER_F(USER_A)\n#DIM USER_A\n#DIM USER_R\nUSER_R=1/USER_G\nRETURN\n", "0", true, false},
			{"lowercase target", "@MAIN", "CALL user_f", "@USER_F\n#DIM USER_R\nUSER_R=1/USER_G\nRETURN\n", "0", true, false},
			{"lowercase target with actual", "@MAIN", "CALL user_f,0", "@USER_F(USER_A)\n#DIM USER_A\n#DIM USER_R\nUSER_R=1/USER_G\nRETURN\n", "0", true, false},
			{"assignment", "@MAIN", "USER_R=USER_F()", "@USER_F\n#FUNCTION\nRETURNF 1/USER_G\n", "0", true, false},
			{"print", "@MAIN", "PRINTV USER_F()", "@USER_F\n#FUNCTION\nRETURNF 1/USER_G\n", "0", true, false},
			{"condition", "@MAIN", "IF USER_F()\nPRINTL body\nENDIF", "@USER_F\n#FUNCTION\nRETURNF 1/USER_G\n", "0", true, false},
			{"lazy", "@MAIN", "USER_R=0?USER_F()#1", "@USER_F\n#FUNCTION\nRETURNF 1/USER_G\n", "0", false, true},
			{"skipped output", "@MAIN", "SKIPDISP 1\nPRINTV USER_F()\nSKIPDISP 0", "@USER_F\n#FUNCTION\nRETURNF 1/USER_G\n", "0", false, true},
		} {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
				source := tc.header + "\n#DIM USER_Z\n#DIM USER_R\nSKIPDISP 0\nUSER_G=" + tc.setup + "\n" + tc.call +
					"\nUSER_Z=0\nPRINTV 1/USER_Z\nRETURN\n" + tc.definition
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full", Proofs: true})
				callLine := 6
				tailLine := 7 + strings.Count(tc.call, "\n") + 1
				if err != nil || hasDiagnostic(result, "ERA146", callLine) != tc.wantCall || hasDiagnostic(result, "ERA146", tailLine) != tc.wantTail {
					t.Fatalf("error=%v diagnostics=%+v", err, result.Diagnostics)
				}
				if tc.wantCall {
					calleeLine := 1 + strings.Count(source[:strings.LastIndex(source, "1/USER_G")], "\n")
					for _, d := range result.Diagnostics {
						if d.Code == "ERA146" && d.Line == callLine {
							if !strings.Contains(d.Message, "USER_F") || !strings.Contains(d.Message, fmt.Sprintf("main.erb:%d", calleeLine)) || d.Proof == nil {
								t.Fatalf("missing callee occurrence or proof: %+v", d)
							}
							return
						}
					}
					t.Fatal("missing contextual diagnostic")
				}
			})
		}
	}
}

func TestContextualTerminalCallsUseTheirOwnInputs(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		calls      []int
		tail       bool
	}{
		{"safe then failing", "USER_G=1\nCALL USER_F\nUSER_G=0\nCALL USER_F\n", []int{7}, false},
		{"failing then safe", "USER_G=0\nCALL USER_F\nUSER_G=1\nCALL USER_F\n", []int{5}, false},
		{"both safe", "USER_G=1\nCALL USER_F\nUSER_G=2\nCALL USER_F\n", nil, true},
		{"separate branches", "IF FLAG:0\nUSER_G=0\nCALL USER_F\nELSE\nUSER_G=1\nCALL USER_F\nENDIF\n", []int{6}, true},
		{"both branches fail", "IF FLAG:0\nUSER_G=0\nCALL USER_F\nELSE\nUSER_G=0\nCALL USER_F\nENDIF\n", []int{6, 9}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
			source := "@MAIN\n#DIM USER_Z\nSKIPDISP 0\n" + tc.body + "USER_Z=0\nPRINTV 1/USER_Z\nRETURN\n@USER_F\n#DIM USER_R\nUSER_R=1/USER_G\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			tail := 5 + strings.Count(tc.body, "\n")
			if hasDiagnostic(result, "ERA146", tail) != tc.tail {
				t.Fatalf("unexpected tail diagnostic: %+v", result.Diagnostics)
			}
			for _, line := range tc.calls {
				if !hasDiagnostic(result, "ERA146", line) {
					t.Fatalf("missing failing call at %d: %+v", line, result.Diagnostics)
				}
			}
			for _, d := range result.Diagnostics {
				if d.Code == "ERA146" && d.Line != tail && !strings.Contains(d.Message, "USER_F") {
					t.Fatalf("unexpected diagnostic: %+v", d)
				}
			}
		})
	}
}

func TestContextualTerminalCallWithoutSuccessor(t *testing.T) {
	for _, command := range []string{"CALL", "JUMP", "TRYJUMP", "JUMPFORM"} {
		t.Run(command, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
			source := "@MAIN\nUSER_G=0\n" + command + " USER_F\n@USER_F\n#DIM USER_R\nUSER_R=1/USER_G\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
			if err != nil || !hasDiagnostic(result, "ERA146", 3) {
				t.Fatalf("error=%v diagnostics=%+v", err, result.Diagnostics)
			}
		})
	}
}

func TestContextualTerminalCallActualFacts(t *testing.T) {
	for _, tc := range []struct {
		name, value, actual string
		failure             bool
	}{
		{"zero", "0", "USER_X", true},
		{"nonzero", "1", "USER_X", false},
		{"expression", "1", "USER_X-1", true},
		{"unknown", "RAND:2", "USER_X", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_X\nUSER_X=" + tc.value + "\nCALL USER_F," + tc.actual + "\nRETURN\n@USER_F(USER_A)\n#DIM USER_A\n#DIM USER_R\nUSER_R=1/USER_A\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
			if err != nil || hasDiagnostic(result, "ERA146", 4) != tc.failure {
				t.Fatalf("error=%v diagnostics=%+v", err, result.Diagnostics)
			}
		})
	}
}

func TestContextualTerminalExpressionActualFacts(t *testing.T) {
	for _, call := range []string{"USER_R=USER_F(USER_X)", "PRINTV USER_F(USER_X)", "PRINTFORM {USER_F(USER_X)}", "PRINTV USER_F(1),USER_F(USER_X)", "PRINTFORM {USER_F(USER_X)}{USER_F(1)}", "USER_R=USER_F(1)+USER_F(USER_X)", "IF USER_F(USER_X)\nENDIF"} {
		t.Run(call, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_X\n#DIM USER_R\nSKIPDISP 0\nUSER_X=0\n" + call + "\nRETURN\n@USER_F(USER_A)\n#FUNCTION\n#DIM USER_A\nRETURNF 1/USER_A\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
			if err != nil || !hasDiagnostic(result, "ERA146", 6) {
				t.Fatalf("error=%v diagnostics=%+v", err, result.Diagnostics)
			}
		})
	}
}

func TestContextualTerminalBranches(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, tc := range []struct {
			name, body, callCode string
			localErrors          int
			tail                 bool
		}{
			{"local both fail", "USER_N=0\nIF RAND:2\nUSER_R=1/USER_N\nELSE\nUSER_R=2/USER_N\nENDIF", "", 2, false},
			{"local may return", "USER_N=0\nIF RAND:2\nUSER_R=1/USER_N\nENDIF", "", 1, true},
			{"known false branch", "USER_N=0\nIF USER_N\nRETURN\nELSE\nUSER_R=1/USER_N\nENDIF", "", 1, false},
			{"known branch returns", "USER_N=1\nIF USER_N\nRETURN\nELSE\nUSER_R=1/(USER_N-1)\nENDIF", "", 0, true},
			{"global both fail", "IF RAND:2\nUSER_R=1/USER_G\nELSE\nUSER_R=2/USER_G\nENDIF", "ERA146", 0, false},
			{"global may return", "IF RAND:2\nUSER_R=1/USER_G\nENDIF", "", 0, true},
			{"different failure kinds", "USER_N=-9223372036854775807-1\nIF RAND:2\nUSER_R=1/USER_G\nELSE\nUSER_R=USER_N/-1\nENDIF", "ERA156", 1, false},
		} {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
				prefix := "@MAIN\n#DIM USER_Z\nSKIPDISP 0\nUSER_G=0\nCALL USER_F\nUSER_Z=0\nPRINTV 1/USER_Z\nRETURN\n@USER_F\n#DIM USER_N\n#DIM USER_R\n"
				source := prefix + tc.body + "\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full", Proofs: true})
				if err != nil {
					t.Fatal(err)
				}
				if hasDiagnostic(result, "ERA146", 7) != tc.tail {
					t.Fatalf("tail = %v: %+v", tc.tail, result.Diagnostics)
				}
				if tc.callCode != "" && !hasDiagnostic(result, tc.callCode, 5) {
					t.Fatalf("missing %s at call: %+v", tc.callCode, result.Diagnostics)
				}
				local := 0
				for _, d := range result.Diagnostics {
					if d.Line > 11 && (d.Code == "ERA146" || d.Code == "ERA156") {
						local++
					}
					if d.Line == 5 && d.Code == tc.callCode {
						for i, line := range strings.Split(tc.body, "\n") {
							if strings.Contains(line, "/") && !strings.Contains(d.Message, fmt.Sprintf("main.erb:%d", 12+i)) {
								t.Fatalf("missing branch location %d: %+v", 12+i, d)
							}
						}
					}
				}
				if local != tc.localErrors {
					t.Fatalf("local errors = %d, want %d: %+v", local, tc.localErrors, result.Diagnostics)
				}
			})
		}
	}
}

func TestContextualTerminalDataTable(t *testing.T) {
	for _, tc := range []struct {
		name, initial, option, wantCode, wantSite string
		global                                    bool
	}{
		{"local type", "1", `DEFAULT,"bad"`, "ERA178", "callee", false},
		{"local ordered zero", "1", "DEFAULT,--USER_N,DEFAULT,1/USER_N", "ERA146", "callee", false},
		{"global ordered zero", "1", "DEFAULT,--USER_N,DEFAULT,1/USER_N", "ERA146", "call", true},
		{"global normal", "2", "DEFAULT,--USER_N,DEFAULT,1/USER_N", "ERA146", "tail", true},
		{"global unknown", "FLAG:0", "DEFAULT,--USER_N,DEFAULT,1/USER_N", "ERA146", "tail", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\n"), 0o600)
			setup, declaration := "", "#DIM USER_N\nUSER_N="+tc.initial+"\n"
			if tc.global {
				mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_N\n"), 0o600)
				setup, declaration = "USER_N="+tc.initial+"\n", ""
			}
			prefix := "@MAIN\n#DIM USER_Z\nSKIPDISP 0\n" + setup
			callLine := 1 + strings.Count(prefix, "\n")
			main := "CALL USER_F\nUSER_Z=0\nPRINTV 1/USER_Z\nRETURN\n"
			callee := "@USER_F\n" + declaration + "DT_RELEASE \"d\"\nDT_CREATE \"d\"\n"
			calleeLine := 1 + strings.Count(prefix+main+callee, "\n")
			source := prefix + main + callee + `DT_COLUMN_OPTIONS "d","id",` + tc.option + "\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			wantLine := calleeLine
			switch tc.wantSite {
			case "call":
				wantLine = callLine
			case "tail":
				wantLine = callLine + 2
			}
			var got []string
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA146" || diagnostic.Code == "ERA178" {
					got = append(got, fmt.Sprintf("%s:%d", diagnostic.Code, diagnostic.Line))
				}
			}
			want := []string{fmt.Sprintf("%s:%d", tc.wantCode, wantLine)}
			if len(got) != 1 || got[0] != want[0] {
				t.Fatalf("diagnostics = %v, want %v: %+v", got, want, result.Diagnostics)
			}
		})
	}
}
