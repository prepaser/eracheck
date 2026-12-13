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
	explicit := flowir.ConditionalExpr{
		Condition: flowir.NameExpr("FLAG"),
		WhenTrue: flowir.CallExpr{Name: "FUNC", Args: []flowir.Expr{
			flowir.BinaryExpr{Op: "/", Left: flowir.IntExpr(1), Right: flowir.NameExpr("MAYBE")},
			flowir.BinaryExpr{Op: "/", Left: flowir.IntExpr(1), Right: flowir.NameExpr("ZERO")},
		}},
		WhenFalse: flowir.ArrayExpr{Name: "ARRAY", Indices: []flowir.Expr{flowir.IntExpr(2)}},
	}
	arena := flowir.NewExprArena()
	id, ok := flowir.ParseExprInto(arena, source)
	if !ok {
		t.Fatal("arena parse failed")
	}
	values := flowvalue.Env{"FLAG": flowvalue.Constant(1), "MAYBE": flowvalue.Interval(0, 1), "ZERO": flowvalue.Constant(0)}
	wantDefinite, wantPossible := divisionRisk(explicit, values)
	gotDefinite, gotPossible := divisionRisk(arena.Expression(id), values)
	if !wantDefinite || !wantPossible || gotDefinite != wantDefinite || gotPossible != wantPossible {
		t.Fatalf("arena = %v,%v; explicit = %v,%v", gotDefinite, gotPossible, wantDefinite, wantPossible)
	}
}

func TestArenaConstraintEvaluationMatchesExplicitExpressions(t *testing.T) {
	values := flowvalue.Env{"X": flowvalue.Interval(-2, 2), "$ARRAY:VALUES:0": flowvalue.Constant(1)}
	binary := func(op string, left, right flowir.Expr) flowir.Expr {
		return flowir.BinaryExpr{Op: op, Left: left, Right: right}
	}
	x, zero, one, two := flowir.NameExpr("X"), flowir.IntExpr(0), flowir.IntExpr(1), flowir.IntExpr(2)
	for _, test := range []struct {
		source   string
		explicit flowir.Expr
	}{
		{"X < 0 && X >= 0", binary("&&", binary("<", x, zero), binary(">=", x, zero))},
		{"X < 0 || X >= 0", binary("||", binary("<", x, zero), binary(">=", x, zero))},
		{"VALUES:0 && X == 1", binary("&&", flowir.ArrayExpr{Name: "VALUES", Indices: []flowir.Expr{zero}}, binary("==", x, one))},
		{"(X == 1 || X == 2) && X != 1", binary("&&", binary("||", binary("==", x, one), binary("==", x, two)), binary("!=", x, one))},
	} {
		arena := flowir.NewExprArena()
		id, ok := flowir.ParseExprInto(arena, test.source)
		if !ok {
			t.Fatalf("arena parse failed: %s", test.source)
		}
		want := evalAbstract(test.explicit, values)
		if got := evalAbstract(arena.Expression(id), values); got != want {
			t.Fatalf("%s: arena = %#v, explicit = %#v", test.source, got, want)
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
