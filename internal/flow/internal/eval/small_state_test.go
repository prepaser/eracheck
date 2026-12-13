package eval

import (
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

const (
	testArrayA0             = "$ARRAY:A:0"
	testFunctionContextFact = "$CONTEXT:FUNCTION"
)

func evalConstant(value int) flowvalue.Value    { return flowvalue.Constant(value) }
func evalInterval(min, max int) flowvalue.Value { return flowvalue.Interval(min, max) }

func TestSmallStateMapParity(t *testing.T) {
	initial := flowvalue.Env{
		"X":         evalConstant(1),
		testArrayA0: evalInterval(2, 3),
		"$FUNC:F":   evalConstant(4),
	}
	small := newSmallState(initial)
	mapped := MapStateView{Values: flowvalue.CloneEnv(initial)}
	operations := []func(flowstate.Editor){
		func(state flowstate.Editor) {
			state.SetFact(flowstate.NewFactKey("Y"), evalConstant(2))
		},
		func(state flowstate.Editor) {
			state.SetFact(flowstate.NewFactKey("$ARRAY:A:1"), evalInterval(4, 5))
		},
		func(state flowstate.Editor) {
			state.DeleteFact(flowstate.NewFactKey("X"))
		},
		func(state flowstate.Editor) {
			state.InvalidateFactPrefix(testArrayA0[:len(testArrayA0)-1])
		},
	}
	for _, operation := range operations {
		operation(&small)
		operation(mapped)
		if got := small.MaterializeAbstractState(); !flowvalue.EqualEnv(got, mapped.Values) {
			t.Fatalf("small=%#v map=%#v", got, mapped.Values)
		}
	}
}

func TestSmallStateCloneJoin(t *testing.T) {
	base := newSmallState(flowvalue.Env{"X": evalConstant(0), "Y": evalConstant(1)})
	left := base.CloneAbstractState().(*SmallStateView)
	right := base.CloneAbstractState().(*SmallStateView)
	left.SetFact(flowstate.NewFactKey("X"), evalConstant(1))
	right.SetFact(flowstate.NewFactKey("X"), evalConstant(2))
	right.DeleteFact(flowstate.NewFactKey("Y"))
	joined := left.JoinAbstractState(right).(*SmallStateView)
	want := flowvalue.Env{"X": flowvalue.JoinValue(evalConstant(1), evalConstant(2))}
	if got := joined.MaterializeAbstractState(); !flowvalue.EqualEnv(got, want) {
		t.Fatalf("join=%#v, want %#v", got, want)
	}
	if got := base.MaterializeAbstractState(); !flowvalue.EqualEnv(got, flowvalue.Env{
		"X": evalConstant(0), "Y": evalConstant(1),
	}) {
		t.Fatalf("clone mutated base: %#v", got)
	}
}

func FuzzSmallStateMapParity(f *testing.F) {
	f.Add("X", int64(1), true)
	f.Add(testArrayA0, int64(-1), false)
	f.Fuzz(func(t *testing.T, name string, value int64, remove bool) {
		name = flowir.Key(name)
		if name == "" || flowvalue.ImmutableAbstractName(name) {
			t.Skip()
		}
		initial := flowvalue.Env{"BASE": evalConstant(0)}
		small := newSmallState(initial)
		mapped := MapStateView{Values: flowvalue.CloneEnv(initial)}
		fact := flowstate.NewFactKey(name)
		small.SetFact(fact, evalConstant(int(value)))
		mapped.SetFact(fact, evalConstant(int(value)))
		if remove {
			small.DeleteFact(fact)
			mapped.DeleteFact(fact)
		}
		if got := small.MaterializeAbstractState(); !flowvalue.EqualEnv(got, mapped.Values) {
			t.Fatalf("small=%#v map=%#v", got, mapped.Values)
		}
	})
}
