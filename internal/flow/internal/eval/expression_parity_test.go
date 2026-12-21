package eval

import (
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestDivisionRiskPrefersDefiniteCallArgument(t *testing.T) {
	arena := flowir.NewExprArena()
	id, ok := flowir.ParseExprInto(arena, "FUNC(1 / MAYBE, 1 / ZERO)")
	if !ok {
		t.Fatal("expression parse failed")
	}
	definite, possible := DivisionRiskID(arena, id, flowvalue.Env{"MAYBE": flowvalue.Interval(0, 1), "ZERO": flowvalue.Constant(0)})
	if !definite || !possible {
		t.Fatalf("definite=%v possible=%v", definite, possible)
	}
}

func TestArenaDivisionRiskMatchesExplicitExpression(t *testing.T) {
	source := "FLAG ? FUNC(1 / MAYBE, 1 / ZERO) # ARRAY:2"
	arena := flowir.NewExprArena()
	id, ok := flowir.ParseExprInto(arena, source)
	if !ok {
		t.Fatal("arena parse failed")
	}
	values := flowvalue.Env{"FLAG": flowvalue.Constant(1), "MAYBE": flowvalue.Interval(0, 1), "ZERO": flowvalue.Constant(0)}
	if d, p := DivisionRiskID(arena, id, values); !d || !p {
		t.Errorf("fault %v %v", d, p)
	}
}
func TestArenaConstraintEvaluation(t *testing.T) {
	values := flowvalue.Env{"X": flowvalue.Interval(-2, 2), "$ARRAY:VALUES:0": flowvalue.Constant(1)}
	for src, want := range map[string]flowvalue.Value{"X < 0 && X >= 0": flowvalue.Constant(0), "X < 0 || X >= 0": flowvalue.Constant(1), "VALUES:0 && X == 1": flowvalue.Unknown(), "(X == 1 || X == 2) && X != 1": flowvalue.Unknown()} {
		arena, id, ok := flowir.ParseScratchExpr(src)
		if !ok || EvalAbstractID(&arena, id, values) != want {
			t.Errorf("mismatch %s", src)
		}
	}
}
func TestGetKeyInactivePathMakesArgumentDivisionConditional(t *testing.T) {
	for _, name := range []string{"GETKEY", "GETKEYTRIGGERED"} {
		operand := flowir.NewOperandIRIn(flowir.NewExprArena(), name+"(1 / 0)")
		if definite, possible := DivisionRiskID(operand.Arena, operand.Expression, nil); definite || possible {
			t.Fatalf("%s: definite=%v possible=%v", name, definite, possible)
		}
	}
}

func TestGraphicsStateCanSkipLaterArgumentDivision(t *testing.T) {
	for source, want := range map[string]bool{
		"GCREATE(1 / 0, 1, 1)": true, "GCREATE(0, 1 / 0, 1)": false,
		"GCLEAR(0, 1 / 0)": true, "GCLEAR(-1, 1 / 0)": false,
		"GCLEAR(0, 0, 1 / 0, 0, 1, 1)":                      false,
		"GDRAWG(0, 1 / 0, 0, 0, 1, 1, 0, 0, 1, 1)":          false,
		"CBGSETBUTTONSPRITE(1 / 0, \"a\", \"b\", 0, 0, 1)":  true,
		"CBGSETBUTTONSPRITE(-1, \"a\", \"b\", 1 / 0, 0, 1)": false,
	} {
		operand := flowir.NewOperandIRIn(flowir.NewExprArena(), source)
		definite, _ := DivisionRiskID(operand.Arena, operand.Expression, nil)
		if definite != want {
			t.Fatalf("%s: definite=%v want=%v", source, definite, want)
		}
	}
}

func TestStoredResourceStateCanSkipLaterArgumentDivision(t *testing.T) {
	for source, want := range map[string]bool{
		"GSAVE(1 / 0, 0)": true, "GSAVE(0, 1 / 0)": false,
		"GETMETH(\"name\", 1 / 0)": false, "DT_CELL_GET(\"missing\", 1 / 0, \"id\")": false,
		"MAP_GETKEYS(\"missing\", 1 / 0)": false, "XML_GET(1 / 0, \"/\")": true,
		"XML_GET(999, \"/\", 0, 1 / 0)": false,
	} {
		operand := flowir.NewOperandIRIn(flowir.NewExprArena(), source)
		definite, _ := DivisionRiskID(operand.Arena, operand.Expression, nil)
		if definite != want {
			t.Fatalf("%s: definite=%v want=%v", source, definite, want)
		}
	}
}
