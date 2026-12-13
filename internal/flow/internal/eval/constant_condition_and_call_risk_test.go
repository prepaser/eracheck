package eval

import (
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
)

func TestConstantConditionDoesNotResurrectFailures(t *testing.T) {
	for _, source := range []string{
		"(1/0)&&0", "(1/0)||1", "(1%0)&&0", "(1%0)||1",
		"(X/0)&&0", "(X%0)||1", "((9223372036854775807+1)&&0)", "(1/0)?0#0", "X?(1/0)#0",
		"X && ((1/0)&&0)", "X || ((1/0)||1)", "ABS(1/0)&&0",
		"++X && 0", "X++ || 1", "--X !& 0", "X-- !| 1",
	} {
		arena, id, parsed := flowir.ParseScratchExpr(source)
		if !parsed {
			t.Fatal(source)
		}
		if value, ok := EvalConstConditionID(&arena, id, nil); ok {
			t.Fatalf("condition %s revived as %d", source, value)
		}
	}
}

func TestNestedExpressionCallArgumentDivisionRisk(t *testing.T) {
	arena, id, ok := flowir.ParseScratchExpr("OUTER(1, INNER(2 / ZERO))")
	if !ok {
		t.Fatal("parse failed")
	}
	node := arena.NodeAt(id)
	if node.Kind != model.ExprCall || arena.SymbolValue(node.Symbol()) != "OUTER" || node.Count != 2 {
		t.Fatalf("call node = %#v", node)
	}
	definite, _ := DivisionRiskID(&arena, id, flowvalue.Env{"ZERO": flowvalue.Constant(0)})
	if !definite {
		t.Fatal("division in call argument was missed")
	}
}
