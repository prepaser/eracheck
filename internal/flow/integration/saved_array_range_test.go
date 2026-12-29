package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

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
			result := analyzeWithFile(t, "vars.erh", "#DIM CONST ENTRY_LIMIT = 2000\n#DIM SAVEDATA ENTRY_VALUES, ENTRY_LIMIT\n", "@FILL_ENTRIES(ARG)\n#FUNCTION\nFOR LOCAL,0,"+test.end+"\nENTRY_VALUES:LOCAL = 999\nNEXT\n", 0o644, model.Config{Engine: testEngineEM})
			if got := countDiagnostics(result.Diagnostics, "ERA164"); got != test.want {
				t.Fatalf("got %d want %d: %+v", got, test.want, result.Diagnostics)
			}
		})
	}
}
