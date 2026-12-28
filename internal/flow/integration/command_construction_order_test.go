package integration

import (
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestCommandConstructionOrder(t *testing.T) {
	tests := []struct {
		command, code string
		zero          bool
	}{
		{`PRINTS 1/0`, "ERA156", false},
		{`PRINTS "ok",1/0`, "", true},
		{`PRINTFORMS "ok",1/0`, "", true},
		{`BAR 1/0`, "ERA156", false},
		{`BAR "x",1/0,50`, "ERA156", false},
		{`BAR 1,1/0,50`, "", true},
		{`HTML_PRINT 'text\,,1/0`, "", true},
		{`HTML_PRINT 'text\,1/0`, "", false},
		{`HTML_PRINT 1/0`, "ERA156", false},
		{`HTML_PRINT "ok",1/0`, "", true},
		{`HTML_PRINT "ok","x"+TOSTR(1/0)`, "ERA156", false},
		{`HTML_PRINT TOSTR(1/0),"x"`, "ERA156", true},
	}
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, level := range []string{"light", "full"} {
			for _, test := range tests {
				if engine != "emuera-em" && strings.HasPrefix(test.command, "HTML_PRINT") {
					continue
				}
				t.Run(engine+"/"+level+"/"+test.command, func(t *testing.T) {
					result := analyzeSource(t, "@MAIN\n"+test.command+"\nRETURN\n", model.Config{Engine: engine, AnalysisLevel: level})
					if got := hasDiagnostic(result, "ERA146", 2); got != test.zero {
						t.Errorf("ERA146 = %v, want %v: %+v", got, test.zero, result.Diagnostics)
					}
					if test.code != "" && !hasDiagnostic(result, test.code, 2) {
						t.Errorf("missing %s: %+v", test.code, result.Diagnostics)
					}
				})
			}
		}
	}
}

func TestIgnoredArguments(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, level := range []string{"medium", "heavy", "full"} {
			for _, cmd := range []string{"BAR", "BARL", "PRINTS", "PRINTFORMS"} {
				prefix := "1,2,50,"
				if strings.HasPrefix(cmd, "PRINT") {
					prefix = `"ok",`
				}
				for _, tc := range []struct {
					name, extra, code string
					want              bool
				}{
					{"dynamic-divide", "1/USER_X", "ERA146", false},
					{"literal-divide", "1/0", "ERA146", true},
					{"dynamic-index", "USER_A:USER_I", "ERA138", false},
					{"literal-index", "USER_A:2", "ERA138", true},
					{"mutation", "++USER_X", "ERA146", true},
				} {
					t.Run(engine+"/"+level+"/"+cmd+"/"+tc.name, func(t *testing.T) {
						source := "@MAIN\n#DIM USER_X\n#DIM USER_I\n#DIM USER_A,2\nSKIPDISP 0\nUSER_X=0\nUSER_I=2\n" + cmd + " " + prefix + tc.extra + "\n"
						line := 8
						if tc.name == "mutation" {
							source += "PRINTV 1/USER_X\n"
							line++
						}
						source += "RETURN\n"
						result := analyzeSource(t, source, model.Config{Engine: engine, AnalysisLevel: level})
						if got := hasDiagnostic(result, tc.code, line); got != tc.want {
							t.Fatalf("%s = %v, want %v: %+v", tc.code, got, tc.want, result.Diagnostics)
						}
					})
				}
			}
		}
	}
}

func TestIgnoredArgumentCall(t *testing.T) {
	for _, command := range []string{"BAR 1,2,50,USER_F()", `PRINTS "ok",USER_F()`, `PRINTFORMS "ok",USER_F()`} {
		t.Run(command, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_X\nSKIPDISP 0\nUSER_X=0\n" + command + "\nPRINTV 1/USER_X\nRETURN\n@USER_F()\n#FUNCTION\nTARGET=1\nRETURNF 1\n"
			result := analyzeSource(t, source, model.Config{Engine: "emuera-em", AnalysisLevel: "full"})
			if !hasDiagnostic(result, "ERA146", 6) {
				t.Fatalf("ignored call changed USER_X: %+v", result.Diagnostics)
			}
		})
	}
}

func TestRequiredArgumentMutation(t *testing.T) {
	for _, command := range []string{"BAR ++USER_X,2,50,0", `PRINTS TOSTR(++USER_X),0`, `PRINTFORMS TOSTR(++USER_X),0`} {
		t.Run(command, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_X\nSKIPDISP 0\nUSER_X=0\n" + command + "\nPRINTV 1/USER_X\nRETURN\n"
			result := analyzeSource(t, source, model.Config{Engine: "emuera-em", AnalysisLevel: "full"})
			if hasDiagnostic(result, "ERA146", 6) {
				t.Fatalf("required increment was ignored: %+v", result.Diagnostics)
			}
		})
	}
}
