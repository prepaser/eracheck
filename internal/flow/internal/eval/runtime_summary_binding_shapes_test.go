package eval

import (
	"reflect"
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestSummaryActualDependencyShapes(t *testing.T) {
	for _, test := range []struct {
		source string
		facts  map[string]bool
	}{
		{"-(A+B)", map[string]bool{"A": true, "B": true}}, {"X ? A # B", map[string]bool{"X": true, "A": true, "B": true}},
		{"TABLE:1:2", map[string]bool{"$ARRAY:TABLE:1:2": true}}, {`"text"`, map[string]bool{}},
		{"A+F(1)", nil}, {"F(1)+A", nil}, {"F(1) ? A # B", nil}, {"X ? A # F(1)", nil},
		{"TABLE:INDEX", nil}, {"TABLE:-1", nil},
	} {
		operand := flowir.NewOperandIRIn(flowir.NewExprArena(), test.source)
		facts, ok := summaryCallActualFacts(operand.Arena, operand.Expression)
		if ok != (test.facts != nil) || !reflect.DeepEqual(facts, test.facts) {
			t.Fatalf("%s: %v/%v != %v", test.source, facts, ok, test.facts)
		}
	}
	if _, ok := summaryCallActualFacts(nil, 0); ok {
		t.Fatal("missing actual accepted")
	}
}

func TestSummaryActualCompoundIndexFacts(t *testing.T) {
	operand := flowir.NewOperandIRIn(flowir.NewExprArena(), "TABLE:(INDEX+2):((OTHER*2)-1)")
	state := MapStateView{Values: flowvalue.Env{"INDEX": flowvalue.Constant(3), "OTHER": flowvalue.Constant(4)}}
	facts, ok := summaryCallActualFactsWithState(operand.Arena, operand.Expression, nil, map[string]bool{}, state)
	want := map[string]bool{"$ARRAY:TABLE:5:7": true, "INDEX": true, "OTHER": true}
	if !ok || !reflect.DeepEqual(facts, want) {
		t.Fatalf("compound index facts = %#v, %v; want %#v", facts, ok, want)
	}
	if _, ok := summaryCallActualFactsWithState(operand.Arena, operand.Expression, nil, map[string]bool{}, MapStateView{Values: flowvalue.Env{"INDEX": flowvalue.Interval(1, 2), "OTHER": flowvalue.Constant(4)}}); ok {
		t.Fatal("non-exact compound index accepted")
	}
}

func TestSummaryActualCompoundIndexRejectsUnsafeExpressions(t *testing.T) {
	for _, source := range []string{"TABLE:(INDEX/RATIO)", "TABLE:(F(INDEX)+1)"} {
		operand := flowir.NewOperandIRIn(flowir.NewExprArena(), source)
		state := MapStateView{Values: flowvalue.Env{"INDEX": flowvalue.Constant(1), "RATIO": flowvalue.Constant(2)}}
		if _, ok := summaryCallActualFactsWithState(operand.Arena, operand.Expression, nil, map[string]bool{}, state); ok {
			t.Fatalf("unsafe compound index accepted: %s", source)
		}
	}
	overflow := flowir.NewOperandIRIn(flowir.NewExprArena(), "TABLE:(INDEX+1)")
	if _, ok := summaryCallActualFactsWithState(overflow.Arena, overflow.Expression, nil, map[string]bool{}, MapStateView{Values: flowvalue.Env{"INDEX": flowvalue.Constant(flowir.IntMax())}}); ok {
		t.Fatal("overflowing compound index accepted")
	}
}

func TestNestedSummaryCallDiscovery(t *testing.T) {
	for _, source := range []string{"F(1)", "ABS(-F(1))", "A+F(1)", "A ? F(1) # B", "TABLE:F(1)", "ABS(A ? B # F(1))"} {
		operand := flowir.NewOperandIRIn(flowir.NewExprArena(), source)
		if !containsSummaryCall(operand.Arena, operand.Expression, map[string]flowcall.Summary{"F": {}}) {
			t.Fatalf("missed nested call: %s", source)
		}
		if containsSummaryCall(operand.Arena, operand.Expression, nil) {
			t.Fatalf("invented summary: %s", source)
		}
	}
	if containsSummaryCall(nil, 0, nil) {
		t.Fatal("invented expression")
	}
}

func TestSummaryActualDependencyShapesRespectExactNames(t *testing.T) {
	policy := pkpolicy.NamePolicy{Variables: pkpolicy.NameMatchExact, Functions: pkpolicy.NameMatchExact, Labels: pkpolicy.NameMatchExact, Configured: true}
	arena := flowir.NewExprArena()
	arena.NamePolicy = policy
	id, ok := flowir.ParseExprInto(arena, "mixed+Other")
	if !ok {
		t.Fatal("parse exact-name expression")
	}
	facts, ok := summaryCallActualFacts(arena, id)
	if !ok || !reflect.DeepEqual(facts, map[string]bool{"mixed": true, "Other": true}) {
		t.Fatalf("exact-name facts = %#v, %v", facts, ok)
	}
	call, ok := flowir.ParseExprInto(arena, "f(1)")
	if !ok {
		t.Fatal("parse exact-name call")
	}
	if containsSummaryCall(arena, call, map[string]flowcall.Summary{"F": {}}) || !containsSummaryCall(arena, call, map[string]flowcall.Summary{"f": {}}) {
		t.Fatal("exact summary call policy mismatch")
	}
}
