package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"slices"
	"testing"
)

func TestGraphicsLazyChecksRequireProvenRead(t *testing.T) {
	s := `@MAIN
#DIM USER_N
GFILLRECTANGLE 9, 0, 0, 0, 1
	USER_N = GCREATE(0, 10, 10)
GFILLRECTANGLE 0, 0, 0, 0, 1
	USER_N = GDISPOSE(0)
	USER_N = GCREATE(0, 0, 1)
`
	r := analyzeMain(t, []byte(s), 0o644, model.Config{Engine: "emuera-em"})
	assertNoUnexpectedErrors(t, r, "ERA178")
	lines := diagnosticLines(r.Diagnostics, "ERA178")
	if want := []int{5, 7}; !slices.Equal(lines, want) {
		t.Fatalf("ERA178 lines = %v, want %v; diagnostics = %+v", lines, want, r.Diagnostics)
	}
}

func TestSpriteBoundsUseImageLimitsWithoutGuessingDimensions(t *testing.T) {
	result := analyzeSource(t, `@MAIN
#DIM USER_N
USER_N = GCREATE(0, 8192, 1)
USER_N = SPRITEDISPOSE("bounds")
USER_N = SPRITECREATE("bounds", 0, 8192, 0, 1, 1)
`, model.Config{Engine: "emuera-em"})
	assertNoUnexpectedErrors(t, result, "ERA178")
	if !hasDiagnostic(result, "ERA178", 5) {
		t.Fatalf("sprite outside every supported image was accepted: %+v", result.Diagnostics)
	}
}
