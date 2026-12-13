package integration

import (
	"path/filepath"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestEvaluatedCallActualsDoNotPublishStaleZero(t *testing.T) {
	for _, test := range []struct {
		name, actual, initial string
		wantDivision          bool
	}{
		{name: "formatted method", actual: `STRFORM("{USER_VALUE++}")`, initial: "0"},
		{name: "formatted literal", actual: `@"{USER_VALUE++}"`, initial: "0"},
		{name: "disjoint", actual: `STRFORM("{USER_OTHER++}")`, initial: "1"},
		{name: "literal", actual: `STRFORM("plain")`, initial: "1"},
		{name: "zero control", actual: `STRFORM("plain")`, initial: "0", wantDivision: true},
	} {
		for _, engine := range []string{"common", testEngineEM, testEngine1824} {
			for _, level := range []string{"heavy", "full"} {
				t.Run(test.name+"/"+engine+"/"+level, func(t *testing.T) {
					root := t.TempDir()
					mustWriteFile(t, filepath.Join(root, testGlobalFile), []byte("#DIM GLOBAL USER_VALUE\n#DIM GLOBAL USER_OTHER\n"), 0o600)
					source := "@SAFE(USER_TEXT)\n#DIMS USER_TEXT\n#FUNCTIONS\nRETURNF USER_TEXT\n@MAIN\nUSER_VALUE = " + test.initial + "\nUSER_OTHER = 0\nCALLF SAFE, " + test.actual + "\nIF USER_VALUE == 0\nPRINTL stale\nENDIF\nPRINTV 1 / USER_VALUE\nRETURN\n"
					mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
					result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, AnalysisLevel: level})
					if err != nil {
						t.Fatal(err)
					}
					assertNoUnexpectedErrors(t, result, "ERA146")
					if got := hasDiagnostic(result, "ERA146", 12); got != test.wantDivision {
						t.Fatalf("ERA146=%v, want %v: %+v", got, test.wantDivision, result.Diagnostics)
					}
				})
			}
		}
	}
}
