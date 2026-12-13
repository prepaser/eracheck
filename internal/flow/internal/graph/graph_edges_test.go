package graph

import (
	"slices"
	"testing"
)

func TestCFGEdgeSetInlineAndOverflow(t *testing.T) {
	edges := NewCFGEdgeSet(3, 1, 4, 1, 5)
	if edges.Len() != 4 {
		t.Fatalf("len = %d", edges.Len())
	}
	for _, target := range []int{1, 3, 4, 5} {
		if !edges.Has(target) {
			t.Fatalf("missing edge %d: %#v", target, edges)
		}
	}
	edges.Remove(3)
	if edges.Has(3) || edges.Len() != 3 {
		t.Fatalf("remove: %#v", edges)
	}
	clone := CloneEdges([]EdgeSet{edges})
	clone[0].Add(9)
	if edges.Has(9) || !clone[0].Has(9) {
		t.Fatalf("clone aliases source: source=%#v clone=%#v", edges, clone[0])
	}
	edges.Clear()
	if edges.Len() != 0 {
		t.Fatalf("clear: %#v", edges)
	}
}

func TestCFGEdgeSetRemovalPreservesOrder(t *testing.T) {
	for removed := 0; removed < 6; removed++ {
		edges := NewCFGEdgeSet(0, 1, 2, 3, 4, 5)
		edges.Remove(removed)
		want := 0
		for i := 0; i < edges.Len(); i++ {
			if want == removed {
				want++
			}
			if got := edges.At(i); got != want {
				t.Fatalf("remove %d: edge %d = %d, want %d", removed, i, got, want)
			}
			want++
		}
		if edges.Has(removed) || edges.Len() != 5 {
			t.Fatalf("remove %d: %#v", removed, edges)
		}
	}
	edges := NewCFGEdgeSet(1, 2, 3)
	edges.Remove(9)
	if got := edges.Targets(); !slices.Equal(got, []int{1, 2, 3}) {
		t.Fatalf("missing removal changed edges to %v", got)
	}
}

func TestCFGEdgeSetAddAll(t *testing.T) {
	edges := NewCFGEdgeSet(20, 1)
	targets := []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 2, 20}
	edges.AddAll(targets)
	if want := []int{20, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}; !slices.Equal(edges.Targets(), want) {
		t.Fatalf("targets = %v, want %v", edges.Targets(), want)
	}
	edges.Set(0, 21)
	edges.Remove(2)
	edges.AddAll([]int{20, 2, 21})
	if !edges.Has(20) || !edges.Has(2) || edges.Len() != 17 {
		t.Fatalf("mutation and batch = %v", edges.Targets())
	}
}
