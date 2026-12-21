package eval

import (
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
)

func TestGraphicsSelectorMutationRunsOnce(t *testing.T) {
	for _, present := range []int{0, 1} {
		arena := flowir.NewExprArena()
		var args []flowir.OperandIR
		for _, source := range []string{"USER_N++", "0", "0", "0", "1", "++USER_X"} {
			args = append(args, flowir.NewOperandIRIn(arena, source))
		}
		state := MapStateView{Values: abstractEnv{
			flowvalue.AbstractEmueraEMProfileFact: constant(1),
			"$STATE:GRAPHICS:0":                   constant(present),
			"USER_N":                              constant(0),
			"USER_X":                              constant(0),
		}}
		evaluateMutableGuardedOperands("GCLEAR", args, Context{Reader: state, Editor: state}, 0)
		n, x := state.Values["USER_N"], state.Values["USER_X"]
		if !n.IsConstant() || n.Min != 1 || !x.IsConstant() || x.Min != present {
			t.Errorf("present=%d: N=%+v X=%+v", present, n, x)
		}
	}
}

func TestGraphicsGuardRespectsBindings(t *testing.T) {
	for _, test := range []struct {
		shadow, selector string
		want             pkexpr.ArgumentEvaluation
	}{
		{"ABS", "ABS(0)", pkexpr.ArgumentMayEvaluate},
		{"GCLEAR", "-1", pkexpr.ArgumentMustEvaluate},
	} {
		arena := flowir.NewExprArena()
		arena.ConstantBindings = &flowir.ConstantCallBindings{Complete: true, Functions: map[string]flowir.FunctionBinding{
			test.shadow: {Definite: true, Expression: true},
		}}
		args := []flowir.OperandIR{flowir.NewOperandIRIn(arena, test.selector), flowir.NewOperandIRIn(arena, "SIDE_A()")}
		if got := InvocationArgumentEvaluation("GCLEAR", 1, args, nil); got != test.want {
			t.Errorf("shadowed %s: got %v, want %v", test.shadow, got, test.want)
		}
	}
}
