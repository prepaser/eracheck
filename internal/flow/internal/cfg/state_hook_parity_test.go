package cfg

import (
	"testing"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
)

type incomingStateHook struct {
	EmptyCFGHooks
}

func TestStateBackendsDoNotRefineUncertainCondition(t *testing.T) {
	nodes := []Node{testCFGNodeAtFlags("IF USER_X == 0", 1, model.StatementUncertainOperands), testCFGNode("RETURN")}
	initial := flowvalue.Env{"USER_X": flowvalue.Constant(1)}
	interner := flowstate.NewFactInterner()
	facts := flowstate.FactStateFromEnv(interner, initial, flowstate.FactState{})
	state := floweval.NewSmallStateWithAuthority(initial, nil, nodes[0].Source.Model.NamePolicy)
	_, mapFeasible := refineEdgeWithClone(nodes, 0, 1, initial, flowvalue.CloneEnv)
	_, factFeasible := refineFactEdge(nodes, 0, 1, facts, interner)
	_, smallFeasible := refineAbstractStateEdge(nodes, 0, 1, &state)
	if !mapFeasible || !factFeasible || !smallFeasible {
		t.Fatalf("uncertain condition rejected edge: map=%v fact=%v small=%v", mapFeasible, factFeasible, smallFeasible)
	}
}

func (incomingStateHook) PreserveFacts(at int, _ Node, before flowstate.Reader, after flowstate.Editor) {
	if at != 0 {
		return
	}
	if value, ok := before.LookupFact(flowstate.NewFactKey("USER_X")); ok {
		after.SetFact(flowstate.NewFactKey("USER_Y"), value)
	}
}

func TestStateBackendsPreserveIncomingFacts(t *testing.T) {
	nodes, edges, _ := stateBackendCompile([]string{"USER_X=2", "PRINTV USER_X,USER_Y", "RETURN"})
	initial := flowvalue.Env{"USER_X": flowvalue.Constant(1)}
	options := AbstractCFGPropagationOptions{Hooks: incomingStateHook{}}
	results := map[string][]flowvalue.Env{
		"map":          propagateAbstractCFGMapWithOptions(nodes, edges, initial, nil, nil, options),
		"small":        propagateAbstractCFGSmallTableWithOptions(nodes, edges, initial, nil, nil, options).Borrowed(),
		"overlay":      propagateAbstractCFGOverlayTableWithOptions(nodes, edges, initial, nil, nil, options).Borrowed(),
		"materialized": propagateAbstractCFGFactWithOptions(nodes, edges, initial, nil, nil, options),
		"native":       propagateAbstractCFGFactNativeTableWithOptions(nodes, edges, initial, nil, nil, options).Borrowed(),
	}
	for name, states := range results {
		if value := states[1]["USER_Y"]; !value.IsConstant() || value.Min != 1 {
			t.Errorf("%s retained %+v, want incoming USER_X=1", name, value)
		}
	}
}

type resourceEdgeHook struct {
	EmptyCFGHooks
}

func (resourceEdgeHook) RefineResourceEdge(at, next int, _ flowstate.Reader) (string, flowvalue.Value, bool) {
	if at != 0 {
		return "", flowvalue.Value{}, false
	}
	if next == 1 {
		return "$STATE:MAP:items", flowvalue.Constant(1), true
	}
	return "$STATE:MAP:items", flowvalue.Constant(0), true
}

func TestStateBackendsRefineResourceEdges(t *testing.T) {
	nodes, edges, skips := stateBackendCompile([]string{"IF FLAG:0", "PRINTL yes", "ELSE", "PRINTL no", "ENDIF", "RETURN"})
	ApplySIFEdges(nodes, edges, skips)
	options := AbstractCFGPropagationOptions{Hooks: resourceEdgeHook{}}
	results := map[string][]flowvalue.Env{
		"map":          propagateAbstractCFGMapWithOptions(nodes, edges, nil, nil, nil, options),
		"small":        propagateAbstractCFGSmallTableWithOptions(nodes, edges, nil, nil, nil, options).Borrowed(),
		"overlay":      propagateAbstractCFGOverlayTableWithOptions(nodes, edges, nil, nil, nil, options).Borrowed(),
		"materialized": propagateAbstractCFGFactWithOptions(nodes, edges, nil, nil, nil, options),
		"native":       propagateAbstractCFGFactNativeTableWithOptions(nodes, edges, nil, nil, nil, options).Borrowed(),
	}
	for name, states := range results {
		for _, check := range []struct{ at, want int }{{1, 1}, {3, 0}} {
			value := states[check.at]["$STATE:MAP:items"]
			if !value.IsConstant() || value.Min != check.want {
				t.Errorf("%s at node %d retained %+v, want %d", name, check.at, value, check.want)
			}
		}
	}
}
