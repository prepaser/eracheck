package eval

import (
	"testing"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

type evalIntegerReader map[string]int

func (r evalIntegerReader) LookupFact(key flowstate.FactKey) (flowvalue.Value, bool) {
	value, ok := r[key.Name]
	if !ok {
		return flowvalue.Value{}, false
	}
	return flowvalue.Constant(value), true
}

func (r evalIntegerReader) RangeFacts(yield func(flowstate.FactKey, flowvalue.Value) bool) {
	for name, value := range r {
		if !yield(flowstate.NewFactKey(name), flowvalue.Constant(value)) {
			return
		}
	}
}

type evalFallbackReader struct {
	primary, fallback flowstate.Reader
}

func (r evalFallbackReader) LookupFact(key flowstate.FactKey) (flowvalue.Value, bool) {
	if value, ok := r.primary.LookupFact(key); ok {
		return value, true
	}
	return r.fallback.LookupFact(key)
}

func (r evalFallbackReader) RangeFacts(yield func(flowstate.FactKey, flowvalue.Value) bool) {
	seen := map[string]struct{}{}
	if !r.primaryRange(yield, seen) {
		return
	}
	r.fallback.RangeFacts(func(key flowstate.FactKey, value flowvalue.Value) bool {
		if _, ok := seen[key.Name]; ok {
			return true
		}
		return yield(key, value)
	})
}

func (r evalFallbackReader) primaryRange(yield func(flowstate.FactKey, flowvalue.Value) bool, seen map[string]struct{}) bool {
	stopped := false
	r.primary.RangeFacts(func(key flowstate.FactKey, value flowvalue.Value) bool {
		seen[key.Name] = struct{}{}
		if !yield(key, value) {
			stopped = true
			return false
		}
		return true
	})
	return !stopped
}

func evalFactView(initial flowvalue.Env) FactStateView {
	interner := flowstate.NewFactInterner()
	interner.Immutable = ImmutableAbstractEnv(initial)
	mutable := flowvalue.Env{}
	for name, value := range initial {
		if !flowvalue.ImmutableAbstractName(name) {
			mutable[name] = value
		}
	}
	state := flowstate.FactStateFromEnv(interner, mutable, flowstate.FactState{})
	return FactStateView{State: &state, Interner: interner}
}

type evalStateTable struct {
	readers []flowstate.Reader
}

func (t evalStateTable) reader(index int) (flowstate.Reader, bool) {
	if index < 0 || index >= len(t.readers) || t.readers[index] == nil {
		return nil, false
	}
	return t.readers[index], true
}

func TestAbstractStateReadersStopIteration(t *testing.T) {
	initial := flowvalue.Env{"A": flowvalue.Constant(1), "B": flowvalue.Constant(2)}
	mapView := MapStateView{Values: flowvalue.CloneEnv(initial)}
	factView := evalFactView(initial)
	readers := map[string]flowstate.Reader{
		"map":      mapView,
		"fact":     factView,
		"overlay":  newOverlayState(initial),
		"small":    newSmallState(initial),
		"fallback": evalFallbackReader{primary: evalIntegerReader{"A": 1}, fallback: evalIntegerReader{"B": 2}},
	}
	for name, reader := range readers {
		t.Run(name, func(t *testing.T) {
			count := 0
			reader.RangeFacts(func(flowstate.FactKey, flowvalue.Value) bool {
				count++
				return false
			})
			if count != 1 {
				t.Fatalf("visited %d facts after stop", count)
			}
		})
	}
}

func TestAbstractStateTableMapAndFactParity(t *testing.T) {
	facts := flowvalue.Env{"$FUNC:F": flowvalue.Constant(1)}
	initial := flowvalue.WithAbstractFacts(flowvalue.Env{
		"X": flowvalue.Constant(2), "$ARRAY:A:0": flowvalue.Constant(3),
	}, facts)
	mapView := MapStateView{Values: flowvalue.CloneEnv(initial)}
	factView := evalFactView(initial)
	mapTable := evalStateTable{readers: []flowstate.Reader{mapView, nil}}
	factTable := evalStateTable{readers: []flowstate.Reader{factView, nil}}
	for _, name := range []string{"X", "$ARRAY:A:0", "$FUNC:F"} {
		key := flowstate.NewFactKey(name)
		left, leftReached := mapTable.reader(0)
		right, rightReached := factTable.reader(0)
		if !leftReached || !rightReached {
			t.Fatalf("%s: reachable state was lost", name)
		}
		leftValue, leftOK := left.LookupFact(key)
		rightValue, rightOK := right.LookupFact(key)
		if leftOK != rightOK || leftValue != rightValue {
			t.Fatalf("%s: map=(%#v,%t), fact=(%#v,%t)", name, leftValue, leftOK, rightValue, rightOK)
		}
	}
	if _, ok := mapTable.reader(1); ok {
		t.Fatal("unreachable map state is readable")
	}
	if _, ok := factTable.reader(1); ok {
		t.Fatal("unreachable FactID state is readable")
	}
}

func TestAbstractStateTableClear(t *testing.T) {
	view := evalFactView(flowvalue.Env{"X": flowvalue.Constant(1)})
	view.ClearMutableFacts()
	if _, ok := view.LookupFact(flowstate.NewFactKey("X")); ok {
		t.Fatal("cleared state is still readable")
	}
}

func TestAbstractStateTableBorrowedAndDetachedOwnership(t *testing.T) {
	original := flowvalue.Env{"X": flowvalue.Constant(1), "$FUNC:F": flowvalue.Constant(2)}
	mapView := MapStateView{Values: original}
	borrowed := mapView.MaterializeAbstractState()
	borrowed["X"] = flowvalue.Constant(3)
	if value := original["X"]; !value.IsConstant() || value.Min != 3 {
		t.Fatalf("borrowed map state did not retain ownership: %#v", original)
	}
	detached := mapView.CloneAbstractState().MaterializeAbstractState()
	detached["X"] = flowvalue.Constant(4)
	detached["$FUNC:F"] = flowvalue.Constant(5)
	if value := original["X"]; !value.IsConstant() || value.Min != 3 {
		t.Fatalf("detached mutable state changed source: %#v", original)
	}
	if value := original["$FUNC:F"]; !value.IsConstant() || value.Min != 2 {
		t.Fatalf("detached immutable state changed source: %#v", original)
	}

	factView := evalFactView(original)
	factDetached := factView.CloneAbstractState()
	factDetached.ClearMutableFacts()
	factDetached.SetFact(flowstate.NewFactKey("$FUNC:F"), flowvalue.Constant(6))
	if value, ok := factView.LookupFact(flowstate.NewFactKey("$FUNC:F")); !ok || value.Min != 2 {
		t.Fatalf("detached immutable fallback changed source: %#v", value)
	}
}

func TestAbstractStateBackendOperationsParity(t *testing.T) {
	left := flowvalue.Env{"X": flowvalue.Interval(0, 1), "Y": flowvalue.Constant(2)}
	right := flowvalue.Env{"X": flowvalue.Interval(-1, 2), "Z": flowvalue.Constant(3)}
	mapLeft := flowstate.State(MapStateView{Values: left})
	mapRight := flowstate.State(MapStateView{Values: right})
	interner := flowstate.NewFactInterner()
	leftFacts := flowstate.FactStateFromEnv(interner, left, flowstate.FactState{})
	rightFacts := flowstate.FactStateFromEnv(interner, right, flowstate.FactState{})
	factLeft := flowstate.State(FactStateView{State: &leftFacts, Interner: interner})
	factRight := flowstate.State(FactStateView{State: &rightFacts, Interner: interner})

	mapJoined := mapLeft.JoinAbstractState(mapRight)
	factJoined := factLeft.JoinAbstractState(factRight)
	if !flowvalue.EqualEnv(mapJoined.MaterializeAbstractState(), factJoined.MaterializeAbstractState()) {
		t.Fatalf("join mismatch: map=%#v fact=%#v", mapJoined.MaterializeAbstractState(), factJoined.MaterializeAbstractState())
	}
	mapWidened := mapLeft.WidenAbstractState(mapJoined)
	factWidened := factLeft.WidenAbstractState(factJoined)
	if !flowvalue.EqualEnv(mapWidened.MaterializeAbstractState(), factWidened.MaterializeAbstractState()) {
		t.Fatalf("widen mismatch: map=%#v fact=%#v", mapWidened.MaterializeAbstractState(), factWidened.MaterializeAbstractState())
	}
	if !mapLeft.EqualAbstractState(mapLeft.CloneAbstractState()) || !factLeft.EqualAbstractState(factLeft.CloneAbstractState()) {
		t.Fatal("clone changed an abstract state")
	}
}
