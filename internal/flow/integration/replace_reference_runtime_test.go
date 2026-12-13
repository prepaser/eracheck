package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"path/filepath"
	"testing"
)

func TestReplaceModeReferenceValidationFollowsExecution(t *testing.T) {
	const invalid = `PRINTS REPLACE("a", "a", "b", 1)`
	for _, test := range []struct {
		name, body string
		bad        bool
	}{
		{name: "executed", body: invalid, bad: true},
		{name: "dead branch", body: "IF 0\n" + invalid + "\nENDIF"},
		{name: "after return", body: "RETURN\n" + invalid},
		{name: "short circuit", body: `IF 0 && REPLACE("a", "a", "b", 1) == "a"` + "\nENDIF"},
		{name: "unknown mode", body: `PRINTS REPLACE("a", "a", "b", USER_MODE)`},
		{name: "indexed mutable array", body: `PRINTS REPLACE("a", "a", USER_REPL:0, 1)`},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte("@MAIN\n#DIM USER_MODE\n#DIMS USER_REPL,2\n"+test.body+"\nRETURN\n"), 0o600)
			for _, level := range []string{"light", "medium", "heavy", "full"} {
				result, err := AnalyzeWithOptions(dir, model.Config{Engine: "emuera-em", AnalysisLevel: level})
				if err != nil {
					t.Fatal(err)
				}
				bad := false
				for _, diagnostic := range result.Diagnostics {
					bad = bad || diagnostic.Code == "ERA178"
				}
				if bad != test.bad {
					t.Fatalf("%s: ERA178=%t, want %t: %+v", level, bad, test.bad, result.Diagnostics)
				}
			}
		})
	}
}
