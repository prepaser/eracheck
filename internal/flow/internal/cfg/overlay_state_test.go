package cfg

import (
	"strconv"
	"testing"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestOverlayCFGMatchesMap(t *testing.T) {
	nodes, edges, skip := stateBackendCompile([]string{
		"X = 0", "IF FLAG", "X = 1", "ELSE", "X = 2", "ENDIF", "Y = X", "RETURN",
	})
	ApplySIFEdges(nodes, edges, skip)
	ApplyLoopTransfers(nodes, edges)
	initial := flowvalue.Env{"FLAG": flowvalue.Interval(0, 1)}
	liveness := BuildAbstractLiveness(nodes, edges, initial)
	got := stateBackendOverlay(nodes, edges, initial, liveness, "")
	want := stateBackendMap(nodes, edges, initial, liveness, "")
	stateBackendEqualEnvs(t, got, want)
	if err := shadowOverlayStateBackend(nodes, edges, initial, liveness, ""); err != nil {
		t.Fatal(err)
	}
}

func TestOverlayForAndConditionRefinement(t *testing.T) {
	state := flowstate.State(floweval.NewOverlayStateWithAuthority(flowvalue.Env{
		"FLAG": flowvalue.Interval(0, 1),
	}, nil, pkpolicy.NamePolicy{}))
	loop := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement("FOR I, 1, 6, 2"))
	refined, feasible := refineAbstractStateFor(loop, true, state.CloneAbstractState())
	if !feasible {
		t.Fatal("non-empty FOR was rejected")
	}
	value, ok := refined.LookupFact(flowstate.NewFactKey("I"))
	if !ok || value.Min != 1 || value.Max != 5 {
		t.Fatalf("FOR value = %#v, %t", value, ok)
	}

	arena := flowir.NewExprArena()
	id, ok := flowir.ParseExprInto(arena, "!(FLAG != 0)")
	if !ok {
		t.Fatal("condition parse failed")
	}
	refined, feasible = floweval.RefineAbstractStateCondition(
		arena, id, true, state.CloneAbstractState(),
	)
	if !feasible {
		t.Fatal("equivalent condition was rejected")
	}
	value, ok = refined.LookupFact(flowstate.NewFactKey("FLAG"))
	if !ok || !value.IsConstant() || value.Min != 0 {
		t.Fatalf("condition value = %#v, %t", value, ok)
	}
}

func TestOverlaySelectionUsesProjectedCloneCost(t *testing.T) {
	nodes := make([]Node, 4096)
	edges := make([]flowgraph.EdgeSet, len(nodes))
	for i := range nodes {
		nodes[i] = stateBackendNode("V" + strconv.Itoa(i%32) + " = 1")
		if i < 16 {
			edges[i] = flowgraph.NewCFGEdgeSet(i+1, i+2)
		}
	}
	liveness := BuildAbstractLiveness(nodes, edges, nil)
	if !overlayStateCFGSize(len(nodes), cfgBranchCount(edges), liveness) {
		t.Fatal("high projected clone cost did not select overlay")
	}
}
