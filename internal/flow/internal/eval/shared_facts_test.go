package eval

import (
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestReferencedFactsAreVisibleInEveryStateBackend(t *testing.T) {
	initial := flowvalue.WithReferencedAbstractFacts(flowvalue.Env{"X": flowvalue.Constant(2)}, flowvalue.Env{"$CONTEXT:FUNCTION": flowvalue.StringConstant("MAIN")}, flowvalue.Env{"$FUNC:F": flowvalue.Constant(1), "$FUNC:OTHER": flowvalue.Constant(3)}, map[string]bool{"F": true})
	readers := map[string]flowstate.Reader{
		"map":     MapStateView{Values: flowvalue.CloneEnv(initial)},
		"fact":    evalFactView(initial),
		"overlay": newOverlayState(initial),
		"small":   newSmallState(initial),
	}
	for name, reader := range readers {
		t.Run(name, func(t *testing.T) {
			if value, ok := reader.LookupFact(flowstate.NewFactKey("$FUNC:F")); !ok || value != flowvalue.Constant(1) {
				t.Fatalf("selected fact = (%#v, %t)", value, ok)
			}
			if _, ok := reader.LookupFact(flowstate.NewFactKey("$FUNC:OTHER")); ok {
				t.Fatal("unreferenced fact is visible")
			}
			if value, ok := reader.LookupFact(flowstate.NewFactKey("$CONTEXT:FUNCTION")); !ok || value.Text != "MAIN" {
				t.Fatalf("function context = (%#v, %t)", value, ok)
			}
		})
	}
}

func TestConstraintParentRetainsReferencedFacts(t *testing.T) {
	initial := flowvalue.WithReferencedAbstractFacts(flowvalue.Env{}, flowvalue.Env{}, flowvalue.Env{"$FUNC:F": flowvalue.Constant(1)}, map[string]bool{"F": true})
	operand := flowir.NewOperandIRIn(flowir.NewExprArena(), "F()")
	constrained := flowvalue.Env{}
	addConstraintParent(constrained, operand.Arena, operand.Expression, initial)
	delete(initial, flowvalue.AbstractFactsKey)
	if value, ok := flowvalue.AbstractLookup(constrained, "$FUNC:F"); !ok || value != flowvalue.Constant(1) {
		t.Fatalf("summary fact = (%#v, %t)", value, ok)
	}
}
