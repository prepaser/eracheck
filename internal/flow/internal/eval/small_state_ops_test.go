package eval

import (
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestSmallStateOperationsMatchMap(t *testing.T) {
	initial := flowvalue.Env{
		"X": flowvalue.Constant(1), "Y": flowvalue.Interval(0, 2),
		"$ARRAY:A:0": flowvalue.Constant(3), "$FUNC:F": flowvalue.Constant(4),
	}
	mapState := flowstate.State(MapStateView{Values: flowvalue.CloneEnv(initial)})
	smallState := newSmallState(initial)
	small := flowstate.State(&smallState)
	apply := func(state flowstate.State) {
		state.SetFact(flowstate.NewFactKey("X"), flowvalue.Constant(2))
		state.DeleteFact(flowstate.NewFactKey("Y"))
		state.SetFact(flowstate.NewFactKey("$ARRAY:A:1"), flowvalue.Interval(4, 5))
		state.InvalidateFactPrefix("$ARRAY:A:0")
	}
	apply(mapState)
	apply(small)
	if got, want := small.MaterializeAbstractState(), mapState.MaterializeAbstractState(); !flowvalue.EqualEnv(got, want) {
		t.Fatalf("small=%#v map=%#v", got, want)
	}

	mapRight := mapState.CloneAbstractState()
	smallRight := small.CloneAbstractState()
	mapRight.SetFact(flowstate.NewFactKey("X"), flowvalue.Constant(3))
	smallRight.SetFact(flowstate.NewFactKey("X"), flowvalue.Constant(3))
	mapRight.SetFact(flowstate.NewFactKey("Z"), flowvalue.Constant(9))
	smallRight.SetFact(flowstate.NewFactKey("Z"), flowvalue.Constant(9))
	mapJoined := mapState.JoinAbstractState(mapRight)
	smallJoined := small.JoinAbstractState(smallRight)
	got, want := smallJoined.MaterializeAbstractState(), mapJoined.MaterializeAbstractState()
	delete(got, "$FUNC:F")
	delete(want, "$FUNC:F")
	if !flowvalue.EqualEnv(got, want) {
		t.Fatalf("joined small=%#v map=%#v", got, want)
	}
	mapWidened := mapState.WidenAbstractState(mapJoined)
	smallWidened := small.WidenAbstractState(smallJoined)
	got, want = smallWidened.MaterializeAbstractState(), mapWidened.MaterializeAbstractState()
	delete(got, "$FUNC:F")
	delete(want, "$FUNC:F")
	if !flowvalue.EqualEnv(got, want) {
		t.Fatalf("widened small=%#v map=%#v", got, want)
	}

	family := small.CloneAbstractState()
	family.InvalidateFactFamily(flowstate.FactArray)
	if _, ok := family.LookupFact(flowstate.NewFactKey("$ARRAY:A:1")); ok {
		t.Fatal("array family survived invalidation")
	}
	family.ClearMutableFacts()
	if _, ok := family.LookupFact(flowstate.NewFactKey("X")); ok {
		t.Fatal("mutable scalar survived clear")
	}
	if value, ok := family.LookupFact(flowstate.NewFactKey("$FUNC:F")); !ok || value.Min != 4 {
		t.Fatal("immutable function fact was cleared")
	}
	if values := family.(*SmallStateView).MutableLen(); values != 0 {
		t.Fatalf("mutable materialization = %#v", values)
	}
}

func TestCharacterEffectInvalidatesCharacterArrayFacts(t *testing.T) {
	values := flowvalue.Env{
		"$ARRAY:CFLAG:0": flowvalue.Constant(1),
		"$ARRAY:FLAG:0":  flowvalue.Constant(2),
		"CHARANUM":       flowvalue.Constant(3),
	}
	clearEffectState(values, contracts.EffectCharacter)
	for _, name := range []string{"$ARRAY:CFLAG:0", "CHARANUM"} {
		if _, ok := values[name]; ok {
			t.Fatalf("%s survived character effect: %#v", name, values)
		}
	}
	if _, ok := values["$ARRAY:FLAG:0"]; !ok {
		t.Fatalf("ordinary array fact was removed: %#v", values)
	}
}

func TestCharacterEffectInvalidatesInheritedArrayMetadata(t *testing.T) {
	metadata := flowvalue.Constant(1)
	metadata.Metadata = &flowvalue.AbstractValueMetadata{Facts: flowvalue.Env{"USER_LOCAL": flowvalue.Constant(1)}, Parent: flowvalue.Env{"USER_PARENT": flowvalue.Constant(1)}}
	initial := flowvalue.Env{flowvalue.AbstractCharacterArrayMetadataPrefix: metadata, "$ARRAY:USER_LOCAL:0": flowvalue.Constant(1), "$ARRAY:USER_PARENT:0": flowvalue.Constant(2), "$ARRAY:USER_ORDINARY:0": flowvalue.Constant(3)}
	interner := flowstate.NewFactInterner()
	interner.Immutable = ImmutableAbstractEnv(initial)
	facts := flowstate.FactStateFromEnv(interner, initial, flowstate.FactState{})
	small := newSmallState(initial)
	editors := map[string]flowstate.Editor{"map": MapStateView{Values: flowvalue.CloneEnv(initial)}, "fact": FactStateView{State: &facts, Interner: interner}, "small": &small}
	for name, editor := range editors {
		t.Run(name, func(t *testing.T) {
			clearEffectStateView(editor, contracts.EffectCharacter)
			for _, key := range []string{"$ARRAY:USER_LOCAL:0", "$ARRAY:USER_PARENT:0"} {
				if _, ok := editor.LookupFact(flowstate.NewFactKey(key)); ok {
					t.Errorf("%s survived character effect", key)
				}
			}
			if v, ok := editor.LookupFact(flowstate.NewFactKey("$ARRAY:USER_ORDINARY:0")); !ok || v.Min != 3 {
				t.Errorf("ordinary array changed: %#v", v)
			}
		})
	}
}

func TestAbstractStateEditorsShareFactKeySemantics(t *testing.T) {
	initial := flowvalue.Env{
		"VALUE":             flowvalue.Constant(1),
		"$ARRAY:VALUES:0":   flowvalue.Constant(2),
		"$STATE:MAP:sample": flowvalue.Constant(1),
		"CHARANUM":          flowvalue.Constant(3),
		"RESULT":            flowvalue.Constant(4),
	}
	mapValues := flowvalue.CloneEnv(initial)
	interner := flowstate.NewFactInterner()
	facts := flowstate.FactStateFromEnv(interner, initial, flowstate.FactState{})
	editors := []flowstate.Editor{
		MapStateView{Values: mapValues},
		FactStateView{State: &facts, Interner: interner},
	}
	for _, editor := range editors {
		editor.SetFact(flowstate.NewFactKey("OTHER"), flowvalue.Constant(5))
		editor.DeleteFact(flowstate.NewFactKey("VALUE"))
		editor.InvalidateFactFamily(flowstate.FactArray)
		editor.InvalidateFactFamily(flowstate.FactResource)
	}
	got := facts.Materialize(interner)
	if !flowvalue.EqualEnv(mapValues, got) {
		t.Fatalf("FactID state = %#v, map state = %#v", got, mapValues)
	}
	for _, name := range []string{"VALUE", "$ARRAY:VALUES:0", "$STATE:MAP:sample"} {
		if _, ok := got[name]; ok {
			t.Fatalf("%s was not invalidated: %#v", name, got)
		}
	}
	for _, name := range []string{"OTHER", "CHARANUM", "RESULT"} {
		if _, ok := got[name]; !ok {
			t.Fatalf("%s was invalidated: %#v", name, got)
		}
	}
}

func FuzzSmallJoinParity(f *testing.F) {
	f.Add(uint64(1), uint64(2))
	f.Add(^uint64(0), uint64(0))
	f.Fuzz(func(t *testing.T, leftBits, rightBits uint64) {
		left, right := flowvalue.Env{}, flowvalue.Env{}
		for i := range 16 {
			name := string(rune('A' + i))
			if leftBits&(uint64(1)<<i) != 0 {
				left[name] = flowvalue.Interval(i, i+int(leftBits>>uint(i+16)&3))
			}
			if rightBits&(uint64(1)<<i) != 0 {
				right[name] = flowvalue.Interval(i, i+int(rightBits>>uint(i+16)&3))
			}
		}
		smallLeft := newSmallState(left)
		smallRight := smallLeft.CloneAbstractState().(*SmallStateView)
		smallRight.ClearMutableFacts()
		for name, value := range right {
			smallRight.SetFact(flowstate.NewFactKey(name), value)
		}
		got := smallLeft.JoinAbstractState(smallRight).MaterializeAbstractState()
		want := flowvalue.JoinEnv(left, right)
		if !flowvalue.EqualEnv(got, want) {
			t.Fatalf("small=%#v map=%#v", got, want)
		}
	})
}
