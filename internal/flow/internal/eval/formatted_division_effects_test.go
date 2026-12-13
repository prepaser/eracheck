package eval

import (
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"testing"
)

func TestDivisionRiskMutatingDivisor(t *testing.T) {
	for _, tc := range []struct {
		expr string
		z    int
		want bool
	}{
		{"USER_Z / --USER_Z", 1, true},
		{"USER_Z / --USER_Z", 0, false},
		{"USER_Z / ++USER_Z", 0, false},
		{"USER_Z / USER_Z++", 0, true},
		{"USER_Z / USER_Z++", 1, false},
		{"USER_Z / (--USER_Z + 0)", 1, true},
		{"USER_Z / (USER_Z++ + 0)", 0, true},
	} {
		t.Run(tc.expr, func(t *testing.T) {
			arena := flowir.AcquireExpressionScratch()
			defer flowir.ReleaseExpressionScratch(arena)
			operand := flowir.NewOperandIRIn(arena, tc.expr)
			state := MapStateView{Values: flowvalue.Env{"USER_Z": flowvalue.Constant(tc.z)}}
			got, _ := DivisionRiskStateID(operand.Arena, operand.Expression, Context{Reader: state})
			if got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestFormattedWidthFaultTransfer(t *testing.T) {
	arena := flowir.AcquireExpressionScratch()
	defer flowir.ReleaseExpressionScratch(arena)
	for _, source := range []string{`@"{1,USER_W}"`, `STRLENS(@"{1,USER_W}")`} {
		operand := flowir.NewOperandIRIn(arena, source)
		state := MapStateView{Values: flowvalue.Env{"USER_W": flowvalue.Constant(-1), "USER_Z": flowvalue.Constant(0)}}
		if !operand.Parsed || !ExpressionHasStateMutation(arena, operand.Expression) {
			t.Fatalf("%s was not selected for stateful evaluation", source)
		}
		evalAbstractMutableID(arena, operand.Expression, state)
		if _, ok := state.LookupFact(flowstate.NewFactKey("USER_Z")); ok {
			t.Errorf("%s retained facts", source)
		}
	}
}
