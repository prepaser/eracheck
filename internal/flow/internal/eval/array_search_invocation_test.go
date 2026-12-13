package eval

import (
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
)

func TestArraySearchInvocationArgumentReachability(t *testing.T) {
	arena := flowir.NewExprArena()
	args := []flowir.OperandIR{
		flowir.NewOperandIRIn(arena, "USER_A:MUTATE()"),
		flowir.NewOperandIRIn(arena, "MUTATE()"),
		flowir.NewOperandIRIn(arena, "MUTATE()"),
		flowir.NewOperandIRIn(arena, "MUTATE()"),
		flowir.NewOperandIRIn(arena, "MUTATE()"),
	}
	state := MapStateView{Values: flowvalue.Env{flowvalue.AbstractEmueraEMProfileFact: flowvalue.Constant(1)}}
	for _, name := range []string{"MATCH", "CMATCH", "FINDELEMENT", "FINDLASTELEMENT"} {
		t.Run(name, func(t *testing.T) {
			for index := range args {
				want := pkexpr.ArgumentMustEvaluate
				if index == 1 {
					want = pkexpr.ArgumentMayEvaluate
				}
				if got := InvocationArgumentEvaluation(name, index, args, state); got != want {
					t.Fatalf("argument %d evaluation = %v, want %v", index, got, want)
				}
			}
		})
	}
}

func TestArraySearchEvaluatesSelectorsAfterRange(t *testing.T) {
	arena := flowir.NewExprArena()
	args := []flowir.OperandIR{
		flowir.NewOperandIRIn(arena, "USER_A:++USER_X"),
		flowir.NewOperandIRIn(arena, "0"),
		flowir.NewOperandIRIn(arena, "USER_X"),
		flowir.NewOperandIRIn(arena, "1"),
	}
	state := MapStateView{Values: abstractEnv{
		"USER_X":                              constant(0),
		abstractCharacterArrayMetadataPrefix:  characterArrayMetadataValue(abstractEnv{"USER_A": constant(1)}),
		flowvalue.AbstractEmueraEMProfileFact: constant(1),
	}}
	values := evaluateMutableGuardedOperands("CMATCH", args, Context{Reader: state, Editor: state}, 0)
	if len(values) < 3 || !values[0].value.IsConstant() || values[0].value.Min != 0 {
		t.Fatalf("range was not evaluated before selector: %#v", values)
	}
	if value := state.Values["USER_X"]; !value.IsConstant() || value.Min != 1 {
		t.Fatalf("reference selector was not evaluated: %#v", state.Values)
	}
}
