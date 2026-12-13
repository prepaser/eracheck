package eval

import (
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func TestConstraintEnvironmentUsesParentOverlay(t *testing.T) {
	arena := flowir.NewExprArena()
	id, ok := flowir.ParseExprInto(arena, `X == 1 && MAP_EXIST("id")`)
	if !ok {
		t.Fatal("constraint expression did not parse")
	}
	values := abstractEnv{"X": interval(0, 3), "Y": constant(9), testMapIDStateFact: constant(1), "$FUNC:F": constant(2)}
	env := constraintEnvironmentID(arena, id, values)
	if _, ok := env["Y"]; ok {
		t.Fatal("unreferenced mutable value copied")
	}
	for _, name := range []string{testMapIDStateFact, "$FUNC:F"} {
		if value, ok := abstractLookup(env, name); !ok || !value.IsConstant() {
			t.Fatalf("parent fact %q unavailable: %#v, %v", name, value, ok)
		}
	}
	refined, possible := RefineConditionID(env, arena, id, true)
	if !possible || !refined["X"].IsConstant() || refined["X"].Min != 1 {
		t.Fatalf("refined X = %#v, possible = %v", refined["X"], possible)
	}
	if values["X"] != interval(0, 3) {
		t.Fatalf("parent mutated: %#v", values["X"])
	}
}
