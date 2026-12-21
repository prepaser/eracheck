package eval

import (
	"strings"
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
)

func TestLargeExpressionMemoIsEvaluationLocal(t *testing.T) {
	operand := newOperandIR(strings.Repeat("X + ", 80) + "X")
	if !operand.Parsed {
		t.Fatal("parse failed")
	}
	for _, x := range []int{1, 2, 0} {
		state := Context{Reader: MapStateView{Values: flowvalue.Env{"X": flowvalue.Constant(x)}}}
		state = prepareAbstractEvaluation(operand.Arena, operand.Expression, state)
		if state.Memo == nil {
			t.Fatal("large expression has no memo")
		}
		value := EvalAbstractStateID(operand.Arena, operand.Expression, state)
		if !value.IsConstant() || value.Min != 81*x || len(state.Memo.Values) == 0 {
			t.Fatalf("X=%d result=%+v cached=%d", x, value, len(state.Memo.Values))
		}
		other := newOperandIR("7")
		if value := EvalAbstractStateID(other.Arena, other.Expression, state); !value.IsConstant() || value.Min != 7 {
			t.Fatalf("cross-arena cache collision: %+v", value)
		}
	}
}

func TestExpressionAccessMemoSeparatesWriteContext(t *testing.T) {
	operand := newOperandIR("X")
	reader := MapStateView{Values: flowvalue.Env{}}
	memo := &AbstractEvaluationMemo{Arena: operand.Arena, Access: map[ExpressionAccessKey]ExpressionAccess{}}
	for _, written := range []bool{false, true, false} {
		access := expressionAccessMemoID(operand.Arena, operand.Expression, reader, written, memo)
		if access.risk != written || access.writes != written {
			t.Fatalf("written=%t access=%+v", written, access)
		}
	}
}

type divisionPreflightNoFacts struct{}

func (divisionPreflightNoFacts) LookupFact(flowstate.FactKey) (flowvalue.Value, bool) {
	panic("expression without division accessed facts")
}

func (divisionPreflightNoFacts) RangeFacts(func(flowstate.FactKey, flowvalue.Value) bool) {
	panic("expression without division accessed facts")
}

func TestLoadTimeDivisionPreflight(t *testing.T) {
	for _, source := range []string{`GETNUM(ITEMPRICE,"KEY",0) + GETNUM(ITEMPRICE,"/KEY%",0)`, "USER_X + 1"} {
		operand := newOperandIR(source)
		if !operand.Parsed {
			t.Fatalf("cannot parse %q", source)
		}
		if LoadTimeReductionZeroDivision(operand.Arena, operand.Expression, divisionPreflightNoFacts{}) {
			t.Fatalf("unexpected zero division for %q", source)
		}
	}
	for _, source := range []string{"1 / 0", "1 % 0", "1 / (1 - 1)"} {
		operand := newOperandIR(source)
		if !operand.Parsed || !LoadTimeReductionZeroDivision(operand.Arena, operand.Expression, MapStateView{Values: flowvalue.Env{}}) {
			t.Fatalf("missing zero division for %q", source)
		}
	}
}

func TestDivisionPreflightRetainsMalformedExpressions(t *testing.T) {
	arena := flowir.NewExprArena()
	one := arena.Add(model.ExprNode{Kind: model.ExprInteger, Data: 1})
	incomplete := arena.Add(model.ExprNode{Kind: model.ExprBinary, Data: uint64(arena.InternSymbol("+")), Left: one})
	if !expressionMayContainDivision(arena, incomplete) {
		t.Fatal("incomplete expression bypassed the proof")
	}
}

func TestLoadTimeKnownNonDivisionFailure(t *testing.T) {
	state := MapStateView{Values: flowvalue.Env{}}
	for _, tc := range []struct {
		source string
		want   bool
	}{
		{`GETBIT(1,64)`, true},
		{`GETBIT(1,63)`, false},
		{`GETBIT(USER_X,64)`, false},
		{`SQRT(-1)`, true},
		{`SQRT(1)`, false},
		{`SQRT(-1)+LOG(0)`, true},
		{`1/0+SQRT(-1)`, false},
		{`UNICODEBYTE("")`, true},
		{`UNICODEBYTE("x")`, false},
		{`TOSTR(1,"Q")`, true},
		{`TOSTR(1,"D2")`, false},
		{`TOSTR(1,"Q100")`, false},
		{`STRLENS("한")`, false},
		{`1/0`, false},
	} {
		operand := newOperandIR(tc.source)
		if !operand.Parsed {
			t.Fatalf("cannot parse %q", tc.source)
		}
		if got := LoadTimeKnownNonDivisionFailure(operand.Arena, operand.Expression, state); got != tc.want {
			t.Errorf("%s: got %t, want %t", tc.source, got, tc.want)
		}
	}
}
