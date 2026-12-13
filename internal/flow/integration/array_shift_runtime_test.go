package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"path/filepath"
	"slices"
	"testing"
)

func TestArrayShiftRejectsInt32MinimumShift(t *testing.T) {
	for _, engine := range []string{"common", testEngineEM, testEngine1824} {
		t.Run(engine, func(t *testing.T) {
			root := t.TempDir()
			source := `@MAIN
#DIM VALUES,3
#DIM UNKNOWN
ARRAYSHIFT VALUES,-2147483648,0
ARRAYSHIFT VALUES,2147483648,0
ARRAYSHIFT VALUES,-6442450944,0
ARRAYSHIFT VALUES,-2147483648,0,0,1
ARRAYSHIFT VALUES,-2147483648,0,0,0
ARRAYSHIFT VALUES,-2147483648,0,0,UNKNOWN
ARRAYSHIFT VALUES,4294967296,0
`
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: engine})
			if err != nil {
				t.Fatal(err)
			}
			var lines []int
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA156" {
					lines = append(lines, diagnostic.Line)
				}
			}
			if want := []int{4, 5, 6, 7}; !slices.Equal(lines, want) {
				t.Fatalf("ERA156 lines = %v, want %v: %+v", lines, want, result.Diagnostics)
			}
		})
	}
}
