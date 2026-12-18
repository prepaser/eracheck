package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestDynamicCallWithheldCount(t *testing.T) {
	for _, test := range []struct {
		name, body string
		want       int
	}{
		{"unresolved", "CALLFORM %USER_TARGET%\n", 1},
		{"optional unresolved", "TRYCALLFORM %USER_TARGET%\n", 1},
		{"two unresolved", "CALLFORM %USER_TARGET%\nCALLFORM %USER_TARGET%\n", 2},
		{"unreachable", "RETURN\nCALLFORM %USER_TARGET%\n", 0},
		{"static", "CALLFORM USER_F\n", 0},
		{"known variable", "USER_TARGET '= \"USER_F\"\nCALLFORM %USER_TARGET%\n", 0},
		{"resolved batch", "#DIMS USER_S,2\nUSER_S:0 '= \"MISSING\"\nUSER_S:1 '= \"OTHER\"\nTRYCALLFORM %USER_S:0%,1\nTRYCALLFORM %USER_S:1%,1\n", 0},
		{"finite assigned variable", "USER_TARGET '= \"USER_\" + (USER_C ? \"F\" # \"H\")\nCALLFORM %USER_TARGET%\n", 0},
		{"uninitialized branch", "IF USER_C\nUSER_TARGET '= \"USER_F\"\nENDIF\nCALLFORM %USER_TARGET%\n", 1},
		{"finite complete", `CALLFORM %("USER_" + (USER_C ? "F" # "H"))%` + "\n", 0},
		{"optional finite complete", `TRYCALLFORM %("USER_" + (USER_C ? "F" # "H"))%` + "\n", 0},
		{"finite incomplete", `CALLFORM %("USER_" + (USER_C ? "F" # USER_TARGET))%` + "\n", 1},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				root := t.TempDir()
				source := "@MAIN\n#DIM USER_C\n#DIMS USER_TARGET\n" + test.body + "RETURN\n@USER_F\nRETURN\n@USER_H\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				count := 0
				if result.Analysis != nil && result.Analysis.Withheld != nil {
					count = result.Analysis.Withheld.DynamicCalls
				}
				if count != test.want {
					t.Fatalf("withheld = %d, want %d; analysis=%+v diagnostics=%+v", count, test.want, result.Analysis, result.Diagnostics)
				}
			})
		}
	}
}
