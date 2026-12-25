package cfg

import (
	"testing"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestSmallCFGBranchMatchesMap(t *testing.T) {
	nodes, edges, skip := stateBackendCompile([]string{
		"X = 0", "IF FLAG", "X = 1", "ELSE", "X = 2", "ENDIF", "Y = X", "RETURN",
	})
	ApplySIFEdges(nodes, edges, skip)
	ApplyLoopTransfers(nodes, edges)
	initial := flowvalue.Env{"FLAG": flowvalue.Interval(0, 1)}
	liveness := BuildAbstractLiveness(nodes, edges, initial)
	got := stateBackendSmall(nodes, edges, initial, liveness, "")
	want := stateBackendMap(nodes, edges, initial, liveness, "")
	stateBackendEqualEnvs(t, got, want)
}

func TestSmallForAndConditionRefinement(t *testing.T) {
	small := floweval.NewSmallStateWithAuthority(flowvalue.Env{
		"FLAG": flowvalue.Interval(0, 1),
	}, nil, pkpolicy.NamePolicy{})
	state := flowstate.State(&small)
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
