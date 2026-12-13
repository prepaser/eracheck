package cfg

import "testing"

func TestLoopTransfersMatchRecovery(t *testing.T) {
	commands := []string{"FOR", "REPEAT", "NEXT", "REND", "BREAK", "CONTINUE", "PRINTL"}
	nodes := make([]Node, 5)
	for n := range 16807 {
		v := n
		for i := range nodes {
			nodes[i] = Node{Command: commands[v%len(commands)]}
			v /= len(commands)
		}
		edges := make([]edgeSet, len(nodes))
		for i := range edges {
			edges[i].add(i)
		}
		applyLoopTransfers(nodes, edges)
		for i, node := range nodes {
			want := i
			empty := false
			if node.Command == "BREAK" || node.Command == "CONTINUE" {
				depth, start := 0, -1
				for j := i - 1; j >= 0; j-- {
					switch nodes[j].Command {
					case "NEXT", "REND", "WEND", "LOOP":
						depth++
					case "FOR", "REPEAT", "WHILE", "DO":
						if depth == 0 {
							start = j
							j = -1
						} else {
							depth--
						}
					}
				}
				if start >= 0 {
					depth, end := 0, len(nodes)-1
					for j := start + 1; j < len(nodes); j++ {
						switch nodes[j].Command {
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
					if node.Command == "BREAK" {
						want++
						empty = want == len(nodes)
					}
				}
			}
			got := edges[i].list()
			if empty && len(got) != 0 || !empty && (len(got) != 1 || got[0] != want) {
				t.Fatalf("case %d node %d: got %v, want %d (empty=%v)", n, i, got, want, empty)
			}
		}
	}
}
