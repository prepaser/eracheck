package cfg

import (
	"slices"
	"testing"
)

func TestCompileDeduplicatesAndPreservesSuccessorOrder(t *testing.T) {
	graph := Compile([][]int{{2, 2, 1}, {3}, nil, nil}, []bool{false, true})
	if got := graph.Targets[graph.Offsets[0]:graph.Offsets[1]]; len(got) != 2 || got[0] != 2 || got[1] != 1 {
		t.Fatalf("successors = %v", got)
	}
	if len(graph.NonReturning) != 4 || !graph.NonReturning[1] {
		t.Fatalf("non-returning = %v", graph.NonReturning)
	}
}

func TestLargeEdgeBatchAndCompile(t *testing.T) {
	targets := []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 2, 20}
	edges := edgeSet{}
	edges.add(20)
	edges.addAll(targets)
	edges.remove(2)
	edges.addAll([]int{2, 20})
	input := append([]int(nil), edges.list()...)
	input = append(input, -1, 1, 3)
	want := Compile([][]int{input}, []bool{true})
	got := compileUniqueEdges([]edgeSet{edges}, []bool{true})
	if !slices.Equal(got.Offsets, want.Offsets) || !slices.Equal(got.Targets, want.Targets) || !slices.Equal(got.NonReturning, want.NonReturning) {
		t.Fatalf("unique compilation = %#v, want %#v", got, want)
	}
}

func TestReachableStopsAtNonReturningAndIgnoresInvalidTargets(t *testing.T) {
	graph := &Graph{
		Offsets:      []uint32{0, 2, 3, 3},
		Targets:      []uint32{1, 99, 2},
		NonReturning: []bool{false, true, false},
	}
	got := graph.Reachable(nil)
	if len(got) != 3 || !got[0] || !got[1] || got[2] {
		t.Fatalf("reachable = %v", got)
	}
}

func TestPredecessorIndexDeduplicatesAndFiltersReachability(t *testing.T) {
	graph := Compile([][]int{{2, 2, 3}, {2}, {3}, {2}}, nil)
	index := &PredecessorIndex{}
	reachable := []bool{true, false, true, true}
	if got := index.List(graph, 2, reachable); len(got) != 2 || got[0] != 0 || got[1] != 3 {
		t.Fatalf("predecessors = %v", got)
	}
	if got := index.List(graph, 3, reachable); len(got) != 2 || got[0] != 0 || got[1] != 2 {
		t.Fatalf("predecessors = %v", got)
	}
	graph.Targets[4] = 3
	if got := index.List(graph, 2, reachable); len(got) != 1 || got[0] != 0 {
		t.Fatalf("rebuilt predecessors = %v", got)
	}
	if got := index.List(graph, 3, reachable); len(got) != 3 || got[0] != 0 || got[1] != 2 || got[2] != 3 {
		t.Fatalf("rebuilt predecessors = %v", got)
	}
}
