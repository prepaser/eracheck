package cfg

import (
	"testing"

	"github.com/prepaser/eracheck/internal/flow/internal/graph"
)

func TestLoopTransfersMatchRecovery(t *testing.T) {
	commands := []string{"FOR", "REPEAT", "NEXT", "REND", "BREAK", "CONTINUE", "PRINTL"}
	nodes := make([]Node, 5)
	for n := range 16807 {
		v := n
		for i := range nodes {
			nodes[i] = Node{CommandName: commands[v%len(commands)]}
			v /= len(commands)
		}
		edges := make([]graph.EdgeSet, len(nodes))
		for i := range edges {
			edges[i] = graph.NewCFGEdgeSet(i)
		}
		ApplyLoopTransfers(nodes, edges)
		for i, node := range nodes {
			want := i
			empty := false
			if node.Command() == "BREAK" || node.Command() == "CONTINUE" {
				start := EnclosingLoopStart(nodes, i)
				if start >= 0 {
					depth, end := 0, len(nodes)-1
					for j := start + 1; j < len(nodes); j++ {
						switch nodes[j].Command() {
						case "FOR", "REPEAT", "WHILE", "DO":
							depth++
						case "NEXT", "REND", "WEND", "LOOP":
							if depth == 0 {
								end = j
								j = len(nodes)
							} else {
								depth--
							}
						}
					}
					want = end
					if node.Command() == "BREAK" {
						want++
						empty = want == len(nodes)
					}
				}
			}
			if empty && edges[i].Len() != 0 || !empty && (edges[i].Len() != 1 || edges[i].At(0) != want) {
				t.Fatalf("case %d node %d: got %v, want %d (empty=%v)", n, i, edges[i], want, empty)
			}
		}
	}
}
