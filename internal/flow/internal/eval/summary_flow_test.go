package eval

import (
	"fmt"
	"strings"
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func TestDynamicVariableMethodsInvalidateAbstractState(t *testing.T) {
	for _, command := range []string{`SETVAR "VALUE", 2`, `VARSETEX "VALUE", 2`} {
		out := transferAbstract(parseStatement(command), abstractEnv{
			"VALUE":       constant(1),
			"$FUNC:CONST": constant(3),
		})
		if out["VALUE"].Tracked() || out["RESULT"].Tracked() || out["$FUNC:CONST"] != constant(3) {
			t.Fatalf("%s: %#v", command, out)
		}
	}
}

func TestAbstractBooleanConstraintsDetectTautologyAndContradiction(t *testing.T) {
	for source, expected := range map[string]int{
		"VALUE != 0 || VALUE != 2":   1,
		"VALUE == 0 && VALUE == 2":   0,
		"TIME:5 != 0 || TIME:5 != 2": 1,
	} {
		arena, id, ok := flowir.ParseScratchExpr(source)
		if !ok {
			t.Fatal(source)
		}
		value := evalAbstract(arena.Expand(id), abstractEnv{})
		if !value.IsConstant() || value.Min != expected {
			t.Fatalf("%s: got %+v, want %d", source, value, expected)
		}
	}
}

func TestAbstractBooleanConstraintComplexityLimit(t *testing.T) {
	parts := make([]string, 40)
	for i := range parts {
		parts[i] = fmt.Sprintf("VALUE != %d", i)
	}
	arena, id, ok := flowir.ParseScratchExpr(strings.Join(parts, " || "))
	if !ok {
		t.Fatal("parse")
	}
	expression := arena.Expand(id)
	if abstractConstraintComplexity(expression, 16) <= 16 {
		t.Fatal("complexity limit not reached")
	}
	binary, ok := expression.(flowir.BinaryExpr)
	if !ok {
		t.Fatalf("expression = %#v, want binary", expression)
	}
	if value := booleanConstraintValue(binary, nil); value.Tracked() {
		t.Fatalf("%+v", value)
	}
}
