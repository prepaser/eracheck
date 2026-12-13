package eval

import (
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	"testing"
)

func TestArrayMultiSortInvocationLengthGuard(t *testing.T) {
	state := MapStateView{Values: flowvalue.Env{flowvalue.AbstractEmueraEMProfileFact: flowvalue.Constant(1)}}
	for _, tc := range []struct {
		length string
		want   pkexpr.ArgumentEvaluation
	}{{"0", pkexpr.ArgumentSkipped}, {"1", pkexpr.ArgumentMustEvaluate}, {"USER_LENGTH", pkexpr.ArgumentMayEvaluate}} {
		arena := flowir.NewExprArena()
		args := []flowir.OperandIR{flowir.NewOperandIRIn(arena, `"name"`), flowir.NewOperandIRIn(arena, "USER_NAMES"), flowir.NewOperandIRIn(arena, "1"), flowir.NewOperandIRIn(arena, tc.length)}
		if got := InvocationArgumentEvaluation("ARRAYMSORTEX", 0, args, state); got != tc.want {
			t.Errorf("length %s: got %v, want %v", tc.length, got, tc.want)
		}
	}
}
