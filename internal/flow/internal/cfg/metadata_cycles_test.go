package cfg

import (
	"testing"

	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
)

func TestMetadataCycleMembership(t *testing.T) {
	for mask := range 1 << 9 {
		edges := make([]flowgraph.EdgeSet, 3)
		for from := range edges {
			for to := range edges {
				if mask&(1<<(from*len(edges)+to)) != 0 {
					edges[from].Add(to)
				}
			}
		}
		cycles := metadataCycleMembership(edges)
		for start := range edges {
			seen := make([]bool, len(edges))
			var reachable func(int) bool
			reachable = func(node int) bool {
				seen[node] = true
				for i := 0; i < edges[node].Len(); i++ {
					next := edges[node].At(i)
					if next == start || !seen[next] && reachable(next) {
						return true
					}
				}
				return false
			}
			if want := reachable(start); cycles[start] != want {
				t.Fatalf("edges %09b at %d: got %v, want %v", mask, start, cycles[start], want)
			}
		}
	}
}
