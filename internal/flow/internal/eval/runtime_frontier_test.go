package eval

import (
	"math"
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
)

func TestRuntimeBuiltinFrontiers(t *testing.T) {
	for _, test := range []struct {
		name  string
		args  []string
		index int
		facts flowvalue.Env
		want  pkexpr.ArgumentEvaluation
	}{
		{"GETCHARA", []string{"1", "1/USER_X"}, 1, flowvalue.Env{flowvalue.AbstractSPCharacters: flowvalue.Constant(0)}, pkexpr.ArgumentSkipped},
		{"GETCHARA", []string{"1", "1/USER_X"}, 1, flowvalue.Env{flowvalue.AbstractSPCharacters: flowvalue.Constant(1)}, pkexpr.ArgumentMustEvaluate},
		{"GETSPCHARA", []string{"1/USER_X"}, 0, nil, pkexpr.ArgumentMayEvaluate},
		{"GETSPCHARA", []string{"1/USER_X"}, 0, flowvalue.Env{flowvalue.AbstractSPCharacters: flowvalue.Constant(0)}, pkexpr.ArgumentSkipped},
		{"COLOR_FROMRGB", []string{"USER_R", "1/USER_X", "0"}, 1, flowvalue.Env{"USER_R": flowvalue.Constant(256)}, pkexpr.ArgumentSkipped},
		{"COLOR_FROMRGB", []string{"USER_R", "1/USER_X", "0"}, 1, nil, pkexpr.ArgumentMayEvaluate},
		{"CONVERT", []string{"1/USER_X", "3"}, 0, nil, pkexpr.ArgumentSkipped},
		{"CONVERT", []string{"1/USER_X", "10"}, 0, nil, pkexpr.ArgumentMustEvaluate},
		{"CONVERT", []string{"1/USER_X", "3"}, 0, flowvalue.Env{flowvalue.AbstractUserFunctionPrefix + "CONVERT": flowvalue.Constant(1)}, pkexpr.ArgumentMustEvaluate},
		{"REGEXPMATCH", []string{`"x"`, `"["`, "1/USER_X", "USER_A"}, 2, flowvalue.Env{flowvalue.AbstractUserFunctionPrefix + "REGEXPMATCH": flowvalue.Constant(1)}, pkexpr.ArgumentMustEvaluate},
		{"ENUMFILES", []string{`"/"`, `"*"`, "1/USER_X"}, 2, flowvalue.Env{flowvalue.AbstractUserFunctionPrefix + "ENUMFILES": flowvalue.Constant(1)}, pkexpr.ArgumentMustEvaluate},
	} {
		arena := flowir.NewExprArena()
		args := make([]flowir.OperandIR, len(test.args))
		for i, text := range test.args {
			args[i] = flowir.NewOperandIRIn(arena, text)
		}
		state := MapStateView{Values: test.facts}
		if got := InvocationArgumentEvaluation(test.name, test.index, args, state); got != test.want {
			t.Errorf("%s %v: got %v, want %v", test.name, test.args, got, test.want)
		}
	}
}

func TestNativeBuiltinResultBounds(t *testing.T) {
	for _, test := range []struct {
		name     string
		arity    int
		min, max int
	}{
		{"SPRITEWIDTH", 1, -2147483648, 2147483647},
		{"SPRITEHEIGHT", 1, -2147483648, 2147483647},
		{"DT_ROW_SET", 4, -2, math.MaxInt},
		{"DT_ROW_SET", 5, math.MinInt, math.MaxInt},
		{"DT_ROW_SET", 6, -2, math.MaxInt},
	} {
		value, ok := boundedBuiltinResultForEngine(test.name, test.arity, "emuera-em")
		if !ok || value.Min != test.min || value.Max != test.max {
			t.Errorf("%s/%d: got %+v, %v", test.name, test.arity, value, ok)
		}
	}
}

func TestFormattedStringArgumentFrontierWithoutState(t *testing.T) {
	for _, test := range []struct {
		source string
		want   pkexpr.ArgumentEvaluation
	}{
		{`""`, pkexpr.ArgumentSkipped},
		{`@""`, pkexpr.ArgumentSkipped},
		{`@"item"`, pkexpr.ArgumentMustEvaluate},
		{`@"{USER_N}"`, pkexpr.ArgumentMayEvaluate},
	} {
		arena := flowir.NewExprArena()
		args := []flowir.OperandIR{flowir.NewOperandIRIn(arena, test.source), flowir.NewOperandIRIn(arena, "USER_A")}
		if got := InvocationArgumentEvaluation("ENCODETOUNI", 1, args, nil); got != test.want {
			t.Errorf("%s: got %v, want %v", test.source, got, test.want)
		}
	}
}
