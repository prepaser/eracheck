package proof

import (
	"slices"
	"testing"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
)

func TestOrdinaryTerminalDirtySuccessors(t *testing.T) {
	verifier := &runtimeFactLineageVerifier{
		nodes: make([]flowcfg.Node, 6),
		edges: []flowgraph.EdgeSet{
			flowgraph.NewCFGEdgeSet(1, 3), flowgraph.NewCFGEdgeSet(2), {},
			flowgraph.NewCFGEdgeSet(4), flowgraph.NewCFGEdgeSet(5), {},
		},
	}
	plan := ordinaryTerminalPlan{inputs: make([]ordinaryTerminalInput, len(verifier.nodes))}
	skip := make([]flowcfg.SkipDisplayState, len(verifier.nodes))
	if got := plan.changed(verifier, skip, nil); !slices.Equal(got, []bool{true, true, true, true, true, true}) {
		t.Fatalf("initial dirty nodes: %v", got)
	}
	verifier.edges[1].Clear()
	if got := plan.changed(verifier, skip, nil); !slices.Equal(got, []bool{false, true, true, false, false, false}) {
		t.Fatalf("removed edge dirty nodes: %v", got)
	}
	verifier.edges[3].Add(2)
	if got := plan.changed(verifier, skip, nil); !slices.Equal(got, []bool{false, false, true, true, true, true}) {
		t.Fatalf("added edge dirty nodes: %v", got)
	}
	if got := plan.changed(verifier, skip, nil); got == nil || slices.Contains(got, true) {
		t.Fatalf("unchanged dirty nodes: %v", got)
	}
	verifier.nodes[1].OptionalTargetAbsent = true
	outputs := make([]bool, len(verifier.nodes))
	outputs[4] = true
	if got := plan.changed(verifier, skip, outputs); !slices.Equal(got, []bool{false, true, false, false, true, true}) {
		t.Fatalf("changed node inputs: %v", got)
	}
	verifier.edges[5].Add(3)
	if got := plan.changed(verifier, skip, outputs); !slices.Equal(got, []bool{false, false, true, true, true, true}) {
		t.Fatalf("cycle and outgoing edge: %v", got)
	}
	verifier.edges[3].Remove(4)
	if got := plan.changed(verifier, skip, outputs); !slices.Equal(got, []bool{false, false, true, true, true, true}) {
		t.Fatalf("broken cycle: %v", got)
	}
}
