package engine

import "testing"

func TestEdgeSetInlineOverflowLifecycle(t *testing.T) {
	var edges edgeSet
	for _, target := range []int{1, 2, 3, 4} {
		edges.add(target)
	}
	edges.remove(2)
	want := []int{1, 3, 4}
	if got := edges.list(); len(got) != len(want) {
		t.Fatalf("overflow edges = %v", got)
	} else {
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("overflow edges = %v", got)
			}
		}
	}
	edges.clear()
	edges.add(5)
	if got := edges.list(); len(got) != 1 || got[0] != 5 {
		t.Fatalf("reused overflow edges = %v", got)
	}
}
