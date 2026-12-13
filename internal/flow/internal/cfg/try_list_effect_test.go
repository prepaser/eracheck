package cfg

import (
	"testing"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestTryListStateBarrier(t *testing.T) {
	initial := flowvalue.Env{
		"VALUE": flowvalue.Constant(0), "CHARANUM": flowvalue.Constant(0), "RESULT": flowvalue.Constant(0),
		"$ARRAY:VALUES:0": flowvalue.Constant(0), "$STATE:MAP:item": flowvalue.Constant(0),
		"$CONTEXT:FUNCTION": flowvalue.StringConstant("MAIN"),
	}
	for _, command := range []string{"TRYCALLLIST", "TRYJUMPLIST", "TRYGOTOLIST"} {
		node := testCFGNode(command)
		interner := flowstate.NewFactInterner()
		interner.Immutable = floweval.ImmutableAbstractEnv(initial)
		facts := flowstate.FactStateFromEnv(interner, initial, flowstate.FactState{})
		small := floweval.NewSmallStateWithAuthority(initial, nil, pkpolicy.NamePolicy{})
		states := map[string]flowstate.State{
			"map":     floweval.MapStateView{Values: flowvalue.CloneEnv(initial)},
			"fact":    floweval.FactStateView{State: &facts, Interner: interner},
			"overlay": floweval.NewOverlayStateWithAuthority(initial, nil, pkpolicy.NamePolicy{}),
			"small":   &small,
		}
		for backend, state := range states {
			t.Run(command+"/"+backend, func(t *testing.T) {
				out := transferAbstractState(node, state, nil, nil)
				want := initial
				if command != "TRYGOTOLIST" {
					want = floweval.ImmutableAbstractEnv(initial)
				}
				if got := out.MaterializeAbstractState(); !flowvalue.EqualEnv(got, want) {
					t.Fatalf("state = %#v, want %#v", got, want)
				}
				if got := state.MaterializeAbstractState(); !flowvalue.EqualEnv(got, initial) {
					t.Fatalf("transfer changed input: %#v", got)
				}
			})
		}
	}
}
