package cfg

import (
	"fmt"
	"testing"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestSmallStateCFGParity(t *testing.T) {
	nodes, edges, skip := stateBackendCompile([]string{
		"X = 1", "IF X", "Y = 2", "ELSE", "Y = 3", "ENDIF", "Z = Y + 1",
	})
	ApplySIFEdges(nodes, edges, skip)
	ApplyLoopTransfers(nodes, edges)
	liveness := BuildAbstractLiveness(nodes, edges, nil)
	mapped := stateBackendMap(nodes, edges, nil, liveness, "")
	small := stateBackendSmall(nodes, edges, nil, liveness, "")
	stateBackendEqualEnvs(t, mapped, small)
}

func TestSmallStateCFGSelection(t *testing.T) {
	nodes, edges, liveness := smallStateBenchmarkCFG()
	if scheduleAbstractCFGBackend(nodes, edges, liveness).backend != flowreport.AnalysisBackendSmall {
		t.Fatal("compact, branch-heavy CFG did not select the small-state backend")
	}
	for len(liveness.index) <= smallStateMaxFacts {
		liveness.index[fmt.Sprintf("V%d", len(liveness.index))] = len(liveness.index)
	}
	if scheduleAbstractCFGBackend(nodes, edges, liveness).backend == flowreport.AnalysisBackendSmall {
		t.Fatal("oversized live set selected the small-state backend")
	}
}

func TestSmallStateFamiliesWidenAndTable(t *testing.T) {
	base := floweval.NewSmallStateWithAuthority(flowvalue.Env{
		"X":                 flowvalue.Interval(0, 1),
		"$ARRAY:A:0":        flowvalue.Constant(1),
		"$STATE:MAP:item":   flowvalue.Constant(1),
		"CHARANUM":          flowvalue.Constant(2),
		"RESULT":            flowvalue.Constant(3),
		"$CONTEXT:FUNCTION": flowvalue.StringConstant("TEST"),
	}, nil, pkpolicy.NamePolicy{})
	next := base.CloneAbstractState().(*floweval.SmallStateView)
	next.SetFact(flowstate.NewFactKey("X"), flowvalue.Interval(-1, 2))
	before := next.MaterializeAbstractState()
	widened := base.WidenAbstractState(next).(*floweval.SmallStateView)
	value, ok := widened.LookupFact(flowstate.NewFactKey("X"))
	if !ok || value.Min != flowir.IntMin() || value.Max != flowir.IntMax() {
		t.Fatalf("widened X = %#v, %v", value, ok)
	}
	widened.InvalidateFactFamily(flowstate.FactArray)
	widened.InvalidateFactFamily(flowstate.FactResource)
	widened.InvalidateFactFamily(flowstate.FactCharacter)
	widened.InvalidateFactFamily(flowstate.FactEngine)
	count := 0
	widened.RangeFacts(func(flowstate.FactKey, flowvalue.Value) bool {
		count++
		return true
	})
	if count != 2 {
		t.Fatalf("remaining facts = %#v", widened.MaterializeAbstractState())
	}
	table := States{smalls: []*floweval.SmallStateView{widened}, reached: []bool{true}}
	if _, reached := table.Reader(0); !reached || table.Len() != 1 {
		t.Fatal("small state table did not expose a reached state")
	}
	table.Clear(0)
	if _, reached := table.Reader(0); reached {
		t.Fatal("small state table clear kept the state reachable")
	}
	widened.ClearMutableFacts()
	if got := widened.MaterializeAbstractState(); len(got) != 1 {
		t.Fatalf("clear mutable = %#v", got)
	}
	if !flowvalue.EqualEnv(before, next.MaterializeAbstractState()) {
		t.Fatal("widening or pruning mutated the input snapshot")
	}
}

func BenchmarkSmallStateCFG(b *testing.B) {
	nodes, edges, liveness := smallStateBenchmarkCFG()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		propagateAbstractCFGSmallTableWithOptions(nodes, edges, nil, nil, nil, stateBackendOptions(liveness, ""))
	}
}

func BenchmarkMapSmallCFG(b *testing.B) {
	nodes, edges, liveness := smallStateBenchmarkCFG()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		propagateAbstractCFGMapWithOptions(nodes, edges, nil, nil, nil, stateBackendOptions(liveness, ""))
	}
}

func smallStateBenchmarkCFG() ([]Node, []flowgraph.EdgeSet, *AbstractLiveness) {
	sources := make([]string, 0, 128)
	for i := 0; i < 32; i++ {
		sources = append(sources, "X = X + 1", "IF X < 10", "Y = X", "ENDIF")
	}
	nodes, edges, skip := stateBackendCompile(sources)
	ApplySIFEdges(nodes, edges, skip)
	ApplyLoopTransfers(nodes, edges)
	return nodes, edges, BuildAbstractLiveness(nodes, edges, nil)
}
