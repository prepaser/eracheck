package cfg

import (
	"fmt"
	"slices"
	"testing"

	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestArrayLivenessTracksLastConstantUse(t *testing.T) {
	nodes, edges, _ := stateBackendCompile([]string{"USER_A:0=1", "USER_A:1=2", "PRINTV USER_A:0", "RETURN"})
	liveness := BuildAbstractLiveness(nodes, edges, nil)
	if got := liveness.deadArrayFacts(2); !slices.Equal(got, []string{"$ARRAY:USER_A:1"}) {
		t.Fatalf("before print: %v", got)
	}
	if got := liveness.deadArrayFacts(3); !slices.Equal(got, []string{"$ARRAY:USER_A:0"}) {
		t.Fatalf("after print: %v", got)
	}
	liveness.AddReads(map[int][]string{2: {"USER_A"}}, edges)
	if len(liveness.deadArrayFacts(2)) != 0 || len(liveness.deadArrayFacts(3)) != 0 {
		t.Fatal("new reads must invalidate element liveness")
	}
}

func TestArrayLivenessRejectsUnknownUses(t *testing.T) {
	for _, tt := range []struct {
		name    string
		sources []string
		initial flowvalue.Env
	}{
		{"dynamic index", []string{"USER_A:0=1", "USER_A:USER_I=2", "PRINTV USER_A:0", "RETURN"}, nil},
		{"array index read", []string{"USER_A:0=1", "USER_B:1=0", "USER_A:USER_B:1=2", "RETURN"}, nil},
		{"whole array", []string{"USER_A:0=1", "PRINTV USER_A", "RETURN"}, nil},
		{"invalid return expression", []string{"USER_A:0=1", "USER_A:1=2", "RETURNF USER_A:("}, nil},
		{"call", []string{"USER_A:0=1", "CALL OTHER", "RETURN"}, nil},
		{"ref", []string{"USER_A:0=1", "USER_A:1=2", "RETURN"}, flowvalue.Env{"$CONTEXT:REF:USER_A": flowvalue.Constant(1)}},
		{"nested ref", []string{"USER_A:0=1", "USER_A:1=2", "RETURN"}, flowvalue.WithAbstractFacts(nil, flowvalue.Env{"$CONTEXT:HAS_REF": flowvalue.Constant(1)})},
		{"character data", []string{"CFLAG:0=1", "CFLAG:1=2", "RETURN"}, nil},
		{"branch", []string{"USER_A:0=1", "IF FLAG:0", "PRINTV USER_A:0", "ENDIF", "RETURN"}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			nodes, edges, _ := stateBackendCompile(tt.sources)
			liveness := BuildAbstractLiveness(nodes, edges, tt.initial)
			for i := range nodes {
				if got := liveness.deadArrayFacts(i); len(got) != 0 {
					t.Fatalf("node %d: %v", i, got)
				}
			}
		})
	}
}

func TestArrayLivenessSparseLinearStorage(t *testing.T) {
	const count = 5000
	var sources []string
	for i := range count {
		sources = append(sources, fmt.Sprintf("USER_A:%d=%d", i, i))
	}
	sources = append(sources, "RETURN")
	nodes, edges, _ := stateBackendCompile(sources)
	liveness := BuildAbstractLiveness(nodes, edges, nil)
	for i := range count {
		want := fmt.Sprintf("$ARRAY:USER_A:%d", i)
		if got := liveness.deadArrayFacts(i + 1); len(got) != 1 || got[0] != want {
			t.Fatalf("node %d: got %v, want %s", i+1, got, want)
		}
	}
}

func TestArrayLivenessMultiDimensionalAndReadBeforeWrite(t *testing.T) {
	nodes, edges, _ := stateBackendCompile([]string{"USER_A:2:3=1", "USER_A:2:4=USER_A:2:3", "PRINTV USER_A:2:4", "RETURN"})
	liveness := BuildAbstractLiveness(nodes, edges, nil)
	if got := liveness.deadArrayFacts(2); !slices.Equal(got, []string{"$ARRAY:USER_A:2:3"}) {
		t.Fatalf("source should be kept through assignment: %v", got)
	}
	if got := liveness.deadArrayFacts(3); !slices.Equal(got, []string{"$ARRAY:USER_A:2:4"}) {
		t.Fatalf("destination should be kept through print: %v", got)
	}
}

func TestArrayLivenessIncludesReturnExpression(t *testing.T) {
	nodes, edges, _ := stateBackendCompile([]string{"USER_A:0=1", "USER_A:1=2", "RETURNF USER_A:0"})
	liveness := BuildAbstractLiveness(nodes, edges, nil)
	if got := liveness.deadArrayFacts(1); len(got) != 0 {
		t.Fatalf("return value was discarded: %v", got)
	}
	if got := liveness.deadArrayFacts(2); !slices.Equal(got, []string{"$ARRAY:USER_A:1"}) {
		t.Fatalf("unused element should be discarded before return: %v", got)
	}
}

func TestArrayLivenessNoBackwardEdges(t *testing.T) {
	nodes, edges, _ := stateBackendCompile([]string{"USER_A:0=1", "USER_A:1=2", "RETURN"})
	edges[1] = flowgraph.NewCFGEdgeSet(0)
	if got := lastArrayUses(nodes, edges, nil, livenessNamePolicy(nodes)); len(got) != 0 {
		t.Fatalf("loop retained element schedule: %v", got)
	}
}
