package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestFormattedCompletionAndEventOccurrence(t *testing.T) {
	for _, test := range []struct {
		name, source, code string
		line               int
		want               bool
	}{
		{"random quoted", "@MAIN\n#DIM USER_Z\nUSER_Z=0\nPRINTS @\"{RAND:2}{1/USER_Z}\"\nRETURN\n", "ERA146", 4, true},
		{"random width", "@MAIN\n#DIM USER_W\nUSER_W=-1\nPRINTFORM {RAND:2}{1,USER_W}\nRETURN\n", "ERA156", 4, true},
		{"failed prefix", "@MAIN\n#DIM USER_Z\n#DIM USER_B\nUSER_Z=0\nUSER_B=64\nPRINTS @\"{1/USER_Z}{GETBIT(RAND:2,USER_B)}\"\nRETURN\n", "ERA178", 6, false},
		{"event selected", "@EVENTCOMEND\n#DIM USER_Q\n#DIM USER_W\nUSER_Q=1\nUSER_W=-1\nPRINTFORM \\@USER_Q?{1,USER_W}#ok\\@\nRETURN\n@EVENTCOMEND\n#DIM USER_Q\nUSER_Q=0\nRETURN\n", "ERA156", 6, true},
		{"event skipped", "@EVENTCOMEND\n#DIM USER_Q\n#DIM USER_W\nUSER_Q=0\nUSER_W=-1\nPRINTFORM \\@USER_Q?{1,USER_W}#ok\\@\nRETURN\n@EVENTCOMEND\n#DIM USER_Q\nUSER_Q=1\nRETURN\n", "ERA156", 6, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
				t.Run(engine, func(t *testing.T) {
					root := t.TempDir()
					mustWriteFile(t, filepath.Join(root, testMainFile), []byte(test.source), 0o600)
					result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
					if err != nil {
						t.Fatal(err)
					}
					if got := hasDiagnostic(result, test.code, test.line); got != test.want {
						t.Fatalf("%s = %v, want %v: %+v", test.code, got, test.want, result.Diagnostics)
					}
				})
			}
		})
	}
}
