package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"path/filepath"
	"slices"
	"testing"
)

func TestGraphicsLazyChecksRequireProvenRead(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
#DIM USER_N
GFILLRECTANGLE 9, 0, 0, 0, 1
	USER_N = GCREATE(0, 10, 10)
GFILLRECTANGLE 0, 0, 0, 0, 1
	USER_N = GDISPOSE(0)
	USER_N = GCREATE(0, 0, 1)
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, r, "ERA178")
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA178" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{5, 7}; !slices.Equal(lines, want) {
		t.Fatalf("ERA178 lines = %v, want %v; diagnostics = %+v", lines, want, r.Diagnostics)
	}
}

func TestSpriteBoundsUseImageLimitsWithoutGuessingDimensions(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(`@MAIN
#DIM USER_N
USER_N = GCREATE(0, 8192, 1)
USER_N = SPRITEDISPOSE("bounds")
USER_N = SPRITECREATE("bounds", 0, 8192, 0, 1, 1)
`), 0o600)
	result, err := AnalyzeWithOptions(d, model.Config{Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result, "ERA178")
	if !hasDiagnostic(result, "ERA178", 5) {
		t.Fatalf("sprite outside every supported image was accepted: %+v", result.Diagnostics)
	}
}
