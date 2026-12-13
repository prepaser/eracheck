package cfg

import (
	"testing"

	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestPrunedBranchesPreserveLiveFacts(t *testing.T) {
	for _, sources := range [][]string{
		{"IF Z", "PRINTV X", "ELSE", "PRINTV Y", "ENDIF", "RETURN"},
		{"SELECTCASE Z", "CASE 0", "PRINTV X", "CASEELSE", "PRINTV Y", "ENDSELECT", "RETURN"},
	} {
		for _, reverse := range []bool{false, true} {
			nodes, edges, skip := stateBackendCompile(sources)
			ApplySIFEdges(nodes, edges, skip)
			ApplyLoopTransfers(nodes, edges)
			if reverse {
				for index, edge := range edges {
					if edge.Len() == 2 {
						edges[index] = flowgraph.NewCFGEdgeSet(edge.At(1), edge.At(0))
					}
				}
			}
			initial := flowvalue.Env{"X": flowvalue.Constant(1), "Y": flowvalue.Constant(2), "Z": flowvalue.Interval(0, 1)}
			live := BuildAbstractLiveness(nodes, edges, initial)
			want := mapOraclePropagateReference(nodes, edges, initial, nil)
			scratch := &Frame{}
			options := AbstractCFGPropagationOptions{
				Liveness: live, Scratch: scratch, Hooks: EmptyCFGHooks{},
			}
			tables := []struct {
				name   string
				states []flowvalue.Env
			}{
				{"map", propagateAbstractCFGMapWithOptions(nodes, edges, initial, nil, nil, options)},
				{"materialized", propagateAbstractCFGFactWithOptions(nodes, edges, initial, nil, nil, options)},
				{"native", propagateAbstractCFGFactNativeTableWithOptions(nodes, edges, initial, nil, nil, options).Borrowed()},
			}
			for _, table := range tables {
				for at := range nodes {
					for name, value := range want[at] {
						if abstractFactLive(name, live, at) && table.states[at][name] != value {
							t.Fatalf("%s/%s/reverse=%v at %d: live %s = %+v, want %+v", table.name, sources[0], reverse, at, name, table.states[at][name], value)
						}
					}
				}
				assertMapOracleIndependent(t, table.states)
			}
			scratch.ReleaseMapStates()
		}
	}
}

func abstractFactLive(name string, liveness *AbstractLiveness, node int) bool {
	base, ok := livenessFactBase(liveness.policy, name)
	if !ok {
		return true
	}
	i, known := liveness.index[base]
	return !known || liveness.live[node][i/64]&(uint64(1)<<(i%64)) != 0
}
