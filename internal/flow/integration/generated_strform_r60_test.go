package integration

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestGeneratedSTRFORMRuntimeFailures(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, tc := range []struct {
			name, setup, statement, suffix, want string
		}{
			{"literal division", "", `PRINTS STRFORM("{1/0}")`, "", "ERA146"},
			{"literal remainder", "", `PRINTS STRFORM("{1%0}")`, "", "ERA146"},
			{"literal safe", "", `PRINTS STRFORM("{1/1}")`, "", ""},
			{"literal assignment", "", `USER_S '= STRFORM("{1/0}")`, "", "ERA146"},
			{"numeric assignment", "", `USER_N = STRLENS(STRFORM("{1/0}"))`, "", "ERA146"},
			{"condition", "", `IF STRLENS(STRFORM("{1/0}"))` + "\nENDIF", "", "ERA146"},
			{"first operand before literal", "", `PRINTV STRLENS(STRFORM("{1/0}")),1`, "", "ERA146"},
			{"first operand before builtin failure", "", `PRINTV STRLENS(STRFORM("{1/0}")),GETBIT(USER_N,USER_B)`, "", "ERA146"},
			{"uncertain width before builtin", "USER_W=RAND:2-1", `PRINTV STRLENS(STRFORM("{1,USER_W}")),GETBIT(USER_N,USER_B)`, "", ""},
			{"safe width before builtin", "", `PRINTV STRLENS(STRFORM("{1,0}")),GETBIT(USER_N,USER_B)`, "", "ERA178"},
			{"failing width before builtin", "", `PRINTV STRLENS(STRFORM("{1,-1}")),GETBIT(USER_N,USER_B)`, "", "ERA156"},
			{"unknown source before builtin", "IF RAND:2\nUSER_S '= \"{1,-1}\"\nELSE\nUSER_S '= \"safe\"\nENDIF", `PRINTV STRLENS(STRFORM(@"%USER_S%")),GETBIT(USER_N,USER_B)`, "", ""},
			{"selected arm", "", `PRINTS USER_Q?STRFORM("{1/0}")#"ok"`, "", "ERA146"},
			{"unselected arm", "", `PRINTS USER_Q?"ok"#STRFORM("{1/0}")`, "", ""},
			{"generated width", `USER_S '= "{1,-1}"`, `PRINTS STRFORM(@"%USER_S%")`, "", "ERA156"},
			{"generated division", `USER_S '= "{1/0}"`, `PRINTS STRFORM(@"%USER_S%")`, "", "ERA146"},
			{"generated tracked zero", `USER_S '= "{1/USER_Z}"`, `PRINTS STRFORM(@"%USER_S%")`, "", "ERA146"},
			{"generated direct string", `USER_S '= "{1/USER_Z}"`, `PRINTS STRFORM(USER_S)`, "", "ERA146"},
			{"generated tracked width", "USER_S '= \"{1,USER_W}\"\nUSER_W=-1", `PRINTS STRFORM(@"%USER_S%")`, "", "ERA156"},
			{"generated safe tracked width", "USER_S '= \"{1,USER_W}\"\nUSER_W=0", `PRINTS STRFORM(@"%USER_S%")`, "", ""},
			{"generated increment to zero", "USER_S '= \"{++USER_Z}{1/USER_Z}\"\nUSER_Z=-1", `PRINTS STRFORM(@"%USER_S%")`, "", "ERA146"},
			{"generated increment away from zero", `USER_S '= "{++USER_Z}{1/USER_Z}"`, `PRINTS STRFORM(@"%USER_S%")`, "", ""},
			{"generated joined value", "USER_S '= \"{1/USER_Z}\"\nIF RAND:2\nUSER_Z=1\nENDIF", `PRINTS STRFORM(@"%USER_S%")`, "", ""},
			{"generated changed value", "USER_S '= \"{1/USER_Z}\"\nUSER_Z=1", `PRINTS STRFORM(@"%USER_S%")`, "", ""},
			{"wrong destination", "", `USER_N = STRFORM("{1/0}")`, "", "ERA148"},
			{"wrong output type", "", `PRINTS STRLENS(STRFORM("{1/0}"))`, "", "ERA156"},
			{"display skipped", "", "SKIPDISP 1\n" + `PRINTS STRFORM("{1/0}")`, "", ""},
			{"shadowed method", "", `PRINTS STRFORM("{1/0}")`, "@STRFORM(ARGS)\n#FUNCTIONS\nRETURNF \"ok\"\n", ""},
			{"width before division", "", `PRINTS STRFORM("{1,-1}{1/0}")`, "", "ERA156"},
			{"division before width", "", `PRINTS STRFORM("{1/0}{1,-1}")`, "", "ERA146"},
			{"invalid field after division", "", `PRINTS STRFORM("{1/0}{1+\"x\"}")`, "", ""},
		} {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				root := t.TempDir()
				prefix := "@MAIN\n#DIM USER_Q\n#DIM USER_Z\n#DIM USER_N\n#DIM USER_B\n#DIM USER_W\n#DIMS USER_S\nUSER_Q=1\nUSER_Z=0\nUSER_N=1\nUSER_B=64\nSKIPDISP 0\n"
				if tc.setup != "" {
					prefix += tc.setup + "\n"
				}
				line := strings.Count(prefix, "\n") + 1
				if tc.name == "display skipped" {
					line++
				}
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(prefix+tc.statement+"\nRETURN\n"+tc.suffix), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				for _, code := range []string{"ERA146", "ERA156", "ERA148", "ERA178"} {
					if got := hasDiagnostic(result, code, line); got != (tc.want == code) {
						t.Fatalf("%s = %v, want %q: %+v", code, got, tc.want, result.Diagnostics)
					}
				}
			})
		}
	}
}

func TestGeneratedSTRFORMEventOccurrence(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, firstZero := range []bool{false, true} {
			t.Run(engine+"/"+map[bool]string{false: "second", true: "first"}[firstZero], func(t *testing.T) {
				first, second := "1", "0"
				if firstZero {
					first, second = second, first
				}
				source := "@EVENTCOMEND\n#DIM USER_Z\n#DIMS USER_S\nUSER_S '= \"{1/USER_Z}\"\nUSER_Z=" + first + "\nPRINTS STRFORM(@\"%USER_S%\")\nRETURN\n@EVENTCOMEND\n#DIM USER_Z\n#DIMS USER_S\nUSER_S '= \"{1/USER_Z}\"\nUSER_Z=" + second + "\nPRINTS STRFORM(@\"%USER_S%\")\nRETURN\n"
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil || hasDiagnostic(result, "ERA146", 6) != firstZero || hasDiagnostic(result, "ERA146", 13) == firstZero {
					t.Fatalf("event occurrence: %v, %+v", err, result.Diagnostics)
				}
			})
		}
	}
}
