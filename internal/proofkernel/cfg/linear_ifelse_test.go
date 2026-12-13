package cfg

import (
	"math/rand"
	"slices"
	"testing"
)

func TestLinearIfElseEdges(t *testing.T) {
	random := rand.New(rand.NewSource(53))
	for sample := range 500 {
		nodes := make([]Node, 0, 600)
		for range 64 {
			nodes = append(nodes, Node{Command: "IF", ConstantKnown: random.Intn(2) == 0, Constant: random.Intn(2)})
		}
		var generate func(int)
		generate = func(depth int) {
			if depth == 0 || random.Intn(3) == 0 {
				nodes = append(nodes, Node{Command: "PRINTL"})
				return
			}
			nodes = append(nodes, Node{Command: "IF", ConstantKnown: random.Intn(2) == 0, Constant: random.Intn(2)})
			generate(depth - 1)
			for range random.Intn(3) {
				nodes = append(nodes, Node{Command: "ELSEIF", ConstantKnown: random.Intn(2) == 0, Constant: random.Intn(2)})
				generate(depth - 1)
			}
			if random.Intn(2) == 0 {
				nodes = append(nodes, Node{Command: "ELSE"})
				generate(depth - 1)
			}
			nodes = append(nodes, Node{Command: "ENDIF"})
		}
		generate(4)
		for range 64 {
			for range random.Intn(3) {
				nodes = append(nodes, Node{Command: "ELSEIF", ConstantKnown: random.Intn(2) == 0, Constant: random.Intn(2)})
				generate(2)
			}
			if random.Intn(2) == 0 {
				nodes = append(nodes, Node{Command: "ELSE"})
				generate(2)
			}
			nodes = append(nodes, Node{Command: "ENDIF"})
		}
		nodes = append(nodes, Node{})
		initial := make([]edgeSet, len(nodes))
		for i := 0; i+1 < len(nodes); i++ {
			if random.Intn(9) != 0 {
				initial[i].add(i + 1)
			}
		}
		indexed, ordinary := append([]Node(nil), nodes...), append([]Node(nil), nodes...)
		indexedEdges, ordinaryEdges := make([]edgeSet, len(nodes)), make([]edgeSet, len(nodes))
		for i, edge := range initial {
			indexedEdges[i].addAll(edge.list())
			ordinaryEdges[i].addAll(edge.list())
		}
		if !applyLinearIfElseEdges(indexed, indexedEdges) {
			t.Fatal("fast path not selected")
		}
		var stack []openBlock
		for i, node := range ordinary {
			stack = updateStructuredStack(ordinary, ordinaryEdges, stack, node, i, structuredOptions{})
		}

		for i := range nodes {
			if !slices.Equal(indexedEdges[i].list(), ordinaryEdges[i].list()) {
				t.Fatalf("sample %d node %d: indexed edges %v, ordinary edges %v, node %+v", sample, i, indexedEdges[i].list(), ordinaryEdges[i].list(), nodes[i])
			}
		}
	}
}
