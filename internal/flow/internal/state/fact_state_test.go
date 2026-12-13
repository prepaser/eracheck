package state

import (
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

const (
	testCharacterArrayCFlag0 = "$ARRAY:CFLAG:0"
	testOrdinaryArrayFlag0   = "$ARRAY:FLAG:0"
	testArrayT0              = "$ARRAY:T:0"
	testMapResourceFact      = "$RESOURCE:MAP:x"
)

func stateConstant(value int) flowvalue.Value    { return flowvalue.Constant(value) }
func stateInterval(min, max int) flowvalue.Value { return flowvalue.Interval(min, max) }
func stateString(value string) flowvalue.Value   { return flowvalue.StringConstant(value) }

func TestFactStateMapParityExhaustive(t *testing.T) {
	values := []flowvalue.Value{stateConstant(0), stateConstant(1), stateInterval(0, 1), stateString("x")}
	names := []string{"A", "B", testArrayT0, testMapResourceFact, "CHARANUM", "RESULT"}
	for leftMask := 0; leftMask < 1<<len(names); leftMask++ {
		for rightMask := 0; rightMask < 1<<len(names); rightMask++ {
			assertFactStateMapParity(t, values, names, leftMask, rightMask)
		}
	}
}

func assertFactStateMapParity(t *testing.T, values []flowvalue.Value, names []string, leftMask, rightMask int) {
	t.Helper()
	left, right := flowvalue.Env{}, flowvalue.Env{}
	for i, name := range names {
		if leftMask&(1<<i) != 0 {
			left[name] = values[i%len(values)]
		}
		if rightMask&(1<<i) != 0 {
			right[name] = values[(i+rightMask)%len(values)]
		}
	}
	interner := NewFactInterner()
	leftState := FactStateFromEnv(interner, left, FactState{})
	rightState := FactStateFromEnv(interner, right, FactState{})
	if got := leftState.Materialize(interner); !flowvalue.EqualEnv(got, left) {
		t.Fatalf("left %b: %#v != %#v", leftMask, got, left)
	}
	if got := JoinFactStates(interner, leftState, rightState).Materialize(interner); !flowvalue.EqualEnv(got, flowvalue.JoinEnv(left, right)) {
		t.Fatalf("join %b/%b: %#v != %#v", leftMask, rightMask, got, flowvalue.JoinEnv(left, right))
	}
	if EqualFactStates(leftState, rightState) != flowvalue.EqualEnv(left, right) {
		t.Fatalf("equal %b/%b", leftMask, rightMask)
	}
}

func TestFactStateCloneAndFamilyInvalidation(t *testing.T) {
	interner := NewFactInterner()
	base := FactStateFromEnv(interner, flowvalue.Env{
		"A": stateConstant(1), testArrayT0: stateConstant(2),
		testMapResourceFact: stateConstant(3), "CHARANUM": stateConstant(4), "RESULT": stateConstant(5),
	}, FactState{})
	clone := base.Clone()
	clone.Set(interner.Intern("A"), stateConstant(6))
	clone.Invalidate(interner, FactArray)
	clone.Invalidate(interner, FactResource)
	if got := base.Materialize(interner); !got["A"].IsConstant() || got["A"].Min != 1 ||
		!got[testArrayT0].Tracked() || !got[testMapResourceFact].Tracked() {
		t.Fatalf("base mutated: %#v", got)
	}
	got := clone.Materialize(interner)
	if got["A"].Min != 6 || got[testArrayT0].Tracked() || got[testMapResourceFact].Tracked() ||
		!got["CHARANUM"].Tracked() || !got["RESULT"].Tracked() {
		t.Fatalf("clone = %#v", got)
	}
}

func TestCharacterArrayFactsShareCharacterInvalidation(t *testing.T) {
	interner := NewFactInterner()
	state := FactStateFromEnv(interner, flowvalue.Env{
		testCharacterArrayCFlag0: stateConstant(1),
		testOrdinaryArrayFlag0:   stateConstant(2),
		"CHARANUM":               stateConstant(3),
	}, FactState{})
	state.Invalidate(interner, FactCharacter)
	got := state.Materialize(interner)
	if _, ok := got[testCharacterArrayCFlag0]; ok {
		t.Fatalf("character array fact survived character invalidation: %#v", got)
	}
	if _, ok := got["CHARANUM"]; ok {
		t.Fatalf("character count survived character invalidation: %#v", got)
	}
	if _, ok := got[testOrdinaryArrayFlag0]; !ok {
		t.Fatalf("ordinary array fact was removed: %#v", got)
	}
}

func TestFactStateWideningParity(t *testing.T) {
	previous := flowvalue.Env{
		"LOW": stateConstant(0), "HIGH": stateConstant(0), "TEXT": stateString("same"),
	}
	candidate := flowvalue.Env{
		"LOW": stateInterval(-1, 0), "HIGH": stateInterval(0, 1), "TEXT": stateString("same"),
	}
	want := flowvalue.WidenEnv(previous, flowvalue.CloneEnv(candidate))
	interner := NewFactInterner()
	got := WidenFactState(
		interner,
		FactStateFromEnv(interner, previous, FactState{}),
		FactStateFromEnv(interner, candidate, FactState{}),
	).Materialize(interner)
	if !flowvalue.EqualEnv(got, want) {
		t.Fatalf("FactID widening = %#v, map widening = %#v", got, want)
	}
	if got["LOW"].Min != flowir.IntMin() || got["HIGH"].Max != flowir.IntMax() ||
		got["TEXT"].Text != "same" {
		t.Fatalf("unexpected widening result: %#v", got)
	}
}

func TestFactStatePreservesSharedImmutableFactsAtJoin(t *testing.T) {
	facts := flowvalue.Env{"$FUNC:F": stateConstant(1)}
	base := flowvalue.WithAbstractFacts(flowvalue.Env{}, facts)
	left, right := flowvalue.CloneEnv(base), flowvalue.CloneEnv(base)
	left["A"], right["A"] = stateConstant(1), stateConstant(2)
	interner := NewFactInterner()
	got := JoinFactStates(
		interner,
		FactStateFromEnv(interner, left, FactState{}),
		FactStateFromEnv(interner, right, FactState{}),
	).Materialize(interner)
	if value, ok := flowvalue.AbstractLookup(got, "$FUNC:F"); !ok || value != stateConstant(1) {
		t.Fatalf("immutable fact was lost: %#v", got)
	}
}

func FuzzFactStateJoinParity(f *testing.F) {
	f.Add(uint64(1), uint64(2))
	f.Add(^uint64(0), uint64(0))
	f.Fuzz(func(t *testing.T, leftBits, rightBits uint64) {
		left, right := flowvalue.Env{}, flowvalue.Env{}
		for i := 0; i < 16; i++ {
			name := string(rune('A' + i))
			if leftBits&(uint64(1)<<i) != 0 {
				left[name] = stateInterval(i, i+int(leftBits>>uint(i+16)&3))
			}
			if rightBits&(uint64(1)<<i) != 0 {
				right[name] = stateInterval(i, i+int(rightBits>>uint(i+16)&3))
			}
		}
		interner := NewFactInterner()
		got := JoinFactStates(interner,
			FactStateFromEnv(interner, left, FactState{}),
			FactStateFromEnv(interner, right, FactState{}),
		).Materialize(interner)
		if !flowvalue.EqualEnv(got, flowvalue.JoinEnv(left, right)) {
			t.Fatalf("got %#v, want %#v", got, flowvalue.JoinEnv(left, right))
		}
	})
}
