package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"path/filepath"
	"testing"
)

func TestSavedArrayAuthenticatedDimension(t *testing.T) {
	for _, test := range []struct {
		end  string
		want int
	}{
		{"3000", 1}, {"2000", 0}, {"ARG", 0},
	} {
		t.Run(test.end, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM CONST ENTRY_LIMIT = 2000\n#DIM SAVEDATA ENTRY_VALUES, ENTRY_LIMIT\n"), 0o644)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@FILL_ENTRIES(ARG)\n#FUNCTION\nFOR LOCAL,0,"+test.end+"\nENTRY_VALUES:LOCAL = 999\nNEXT\n"), 0o644)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
			if err != nil {
				t.Fatal(err)
			}
			if got := countDiagnostics(result.Diagnostics, "ERA164"); got != test.want {
				t.Fatalf("got %d want %d: %+v", got, test.want, result.Diagnostics)
			}
		})
	}
}
