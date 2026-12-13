package eval

import (
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func TestAbstractBooleanIntervalContainingNegativeAndZeroIsUnknown(t *testing.T) {
	values := abstractEnv{"X": interval(-1, 0), "Y": interval(-2, 0)}
	for _, source := range []string{"X && Y", "X || Y"} {
		arena, id, ok := flowir.ParseScratchExpr(source)
		if !ok {
			t.Fatalf("parse %s", source)
		}
		if value := EvalAbstractID(&arena, id, values); value.Tracked() {
			t.Fatalf("%s: got %+v, want unknown", source, value)
		}
	}
}
