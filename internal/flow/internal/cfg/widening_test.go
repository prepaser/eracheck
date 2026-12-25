package cfg

import (
	"testing"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestFactWideningTracksBoundsIndependently(t *testing.T) {
	var tracker FactWideningTracker
	previous := flowvalue.Env{
		"X": flowvalue.Interval(0, 0),
		"Y": flowvalue.Interval(10, 10),
	}
	first := tracker.Env(3, previous, flowvalue.Env{
		"X": flowvalue.Interval(0, 1),
		"Y": flowvalue.Interval(9, 10),
	})
	if first["X"].Max != 1 || first["Y"].Min != 9 {
		t.Fatalf("first widening = %#v", first)
	}
	current := first
	for i := 2; i <= factWideningDelay; i++ {
		current = tracker.Env(3, current, flowvalue.Env{
			"X": flowvalue.Interval(0, i),
			"Y": flowvalue.Interval(10-i, 10),
		})
	}
	if current["X"].Max != flowir.IntMax() || current["Y"].Min != flowir.IntMin() {
		t.Fatalf("eventual widening = %#v", current)
	}
}

func TestFactWideningDoesNotCountUnchangedFacts(t *testing.T) {
	var tracker FactWideningTracker
	previous := flowvalue.Env{"X": flowvalue.Constant(0), "Y": flowvalue.Constant(0)}
	current := previous
	for i := 1; i <= factWideningDelay; i++ {
		next := flowvalue.Env{"X": flowvalue.Interval(0, i), "Y": flowvalue.Constant(0)}
		if i == factWideningDelay {
			next["Y"] = flowvalue.Interval(0, 1)
		}
		current = tracker.Env(1, current, next)
	}
	if current["X"].Max != flowir.IntMax() || current["Y"].Max != 1 {
		t.Fatalf("independent progress = %#v", current)
	}
}

func TestFactAndSmallWideningParity(t *testing.T) {
	interner := flowstate.NewFactInterner()
	previousEnv := flowvalue.Env{"X": flowvalue.Interval(0, 1)}
	previous := flowstate.FactStateFromEnv(interner, previousEnv, flowstate.FactState{})
	var factTracker FactWideningTracker
	factCurrent := previous
	var smallTracker FactWideningTracker
	smallCurrent := floweval.NewSmallStateWithAuthority(previousEnv, nil, pkpolicy.NamePolicy{})
	for i := 1; i <= factWideningDelay; i++ {
		env := flowvalue.Env{"X": flowvalue.Interval(0, i+1)}
		factNext := flowstate.FactStateFromEnv(interner, env, factCurrent)
		factCurrent = factTracker.Facts(0, interner, factCurrent, factNext)
		smallNext := smallCurrent.CloneAbstractState().(*floweval.SmallStateView)
		smallNext.SetFact(flowstate.NewFactKey("X"), env["X"])
		smallCurrent = *smallTracker.Small(0, &smallCurrent, smallNext)
	}
	gotFact := factCurrent.Materialize(interner)
	gotSmall := smallCurrent.MaterializeAbstractState()
	if !flowvalue.EqualEnv(gotFact, gotSmall) || gotFact["X"].Max != flowir.IntMax() {
		t.Fatalf("fact=%#v small=%#v", gotFact, gotSmall)
	}
}
