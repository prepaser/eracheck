package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestAssignmentPlainStringIsNotFormatted(t *testing.T) {
	for _, tc := range []struct {
		name, statement string
		want            bool
	}{
		{"numeric builtin", `USER_N=STRLENS("{1/0}")`, false},
		{"numeric comparison", `USER_N="{1/0}"=="x"`, false},
		{"numeric concatenation", `USER_N=STRLENS("a"+"{1/0}")`, false},
		{"numeric compound", `USER_N+=STRLENS("{1/0}")`, false},
		{"string compound", `USER_S+="{1/0}"`, false},
		{"escaped quote", `USER_N=STRLENS("\"{1/0}")`, false},
		{"outside literal", `USER_N=STRLENS("{1/0}")+1/0`, true},
		{"invalid text before real fault", `USER_N=STRLENS("{1+\"x\"}")+1/0`, true},
		{"quoted form", `USER_N=STRLENS(@"{1/0}")`, true},
		{"raw form", `USER_S = "{1/0}"`, true},
		{"raw unquoted", `USER_S = {1/0}`, true},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			for _, level := range []string{"light", "medium", "full"} {
				t.Run(tc.name+"/"+engine+"/"+level, func(t *testing.T) {
					root := t.TempDir()
					source := "@MAIN\n#DIM USER_N\n#DIMS USER_S\n" + tc.statement + "\nRETURN\n"
					mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
					result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: level})
					if err != nil || hasDiagnostic(result, "ERA146", 4) != tc.want {
						t.Fatalf("division diagnostic: %v, %+v", err, result.Diagnostics)
					}
				})
			}
		}
	}
}

func TestAssignmentPlainStringDoesNotCreateSourceFacts(t *testing.T) {
	for _, tc := range []struct {
		name, statement, code string
		want                  bool
	}{
		{"plain const increment", `USER_N=STRLENS("{++USER_X}")`, "ERA156", false},
		{"plain argument", `USER_N=STRLENS("{ARG:0}")`, "ERA199", false},
		{"plain comparison", `USER_N=STRLENS("{1<2<3}")`, "ERA197", false},
		{"raw const increment", `USER_S = "{++USER_X}"`, "ERA156", true},
		{"raw argument", `USER_S = "{ARG:0}"`, "ERA199", true},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(tc.name+"/"+engine, func(t *testing.T) {
				root := t.TempDir()
				source := "@MAIN\n#DIM USER_N\n#DIM CONST USER_X=1\n#DIMS USER_S\n" + tc.statement + "\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil || hasDiagnostic(result, tc.code, 5) != tc.want {
					t.Fatalf("source diagnostic: %v, %+v", err, result.Diagnostics)
				}
			})
		}
	}
}
