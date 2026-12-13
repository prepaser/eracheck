package eval

import (
	"testing"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestImmutableFactsStayImmutableAcrossBackends(t *testing.T) {
	initial := abstractEnv{
		"$FUNC:F":       constant(1),
		"$DISABLED:ABS": constant(1),
		"$PROFILE:X":    constant(1),
		"$FACTS":        constant(1),
	}
	backends := []struct {
		name  string
		state flowstate.Editor
	}{
		{name: "map", state: MapStateView{Values: cloneEnv(initial)}},
		{name: "map access", state: MapTransferAccess(cloneEnv(initial), pkpolicy.NamePolicy{})},
		{name: "overlay", state: newOverlayState(initial)},
	}
	small := newSmallState(initial)
	backends = append(backends, struct {
		name  string
		state flowstate.Editor
	}{name: "small", state: &small})

	interner := flowstate.NewFactInterner()
	interner.Immutable = ImmutableAbstractEnv(initial)
	facts := flowstate.FactStateFromEnv(interner, abstractEnv{}, flowstate.FactState{})
	backends = append(backends, struct {
		name  string
		state flowstate.Editor
	}{name: "fact", state: FactStateView{State: &facts, Interner: interner}})

	for _, backend := range backends {
		t.Run(backend.name, func(t *testing.T) {
			backend.state.SetFact(flowstate.NewFactKey("$FUNC:F"), constant(2))
			backend.state.DeleteFact(flowstate.NewFactKey("$DISABLED:ABS"))
			backend.state.SetFact(flowstate.NewFactKey("$PROFILE:X"), constant(2))
			backend.state.DeleteFact(flowstate.NewFactKey("$FACTS"))
			for _, name := range []string{"$FUNC:F", "$DISABLED:ABS", "$PROFILE:X", "$FACTS"} {
				value, ok := backend.state.LookupFact(flowstate.NewFactKey(name))
				if !ok || !flowvalue.SameProofValue(value, initial[name]) {
					t.Errorf("immutable %s changed: got=%#v/%t want=%#v", name, value, ok, initial[name])
				}
			}
		})
	}
}
