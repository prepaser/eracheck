package cfg

import (
	"math/rand"
	"slices"
	"testing"

	"github.com/prepaser/eracheck/internal/flow/internal/graph"
)

func TestLinearIfElseEdgesMatchOrdinaryConstruction(t *testing.T) {
	random := rand.New(rand.NewSource(53))
	for sample := range 500 {
		nodes := make([]Node, 0, 600)
		for range 64 {
			nodes = append(nodes, Node{CommandName: "IF", ConstKnown: random.Intn(2) == 0, Constant: random.Intn(2), ConditionTrue: -1})
		}
		var generate func(int)
		generate = func(depth int) {
			if depth == 0 || random.Intn(3) == 0 {
				nodes = append(nodes, Node{CommandName: "PRINTL", ConditionTrue: -1})
				return
			}
			nodes = append(nodes, Node{CommandName: "IF", ConstKnown: random.Intn(2) == 0, Constant: random.Intn(2), ConditionTrue: -1})
			generate(depth - 1)
			for range random.Intn(3) {
				nodes = append(nodes, Node{CommandName: "ELSEIF", ConstKnown: random.Intn(2) == 0, Constant: random.Intn(2), ConditionTrue: -1})
				generate(depth - 1)
			}
			if random.Intn(2) == 0 {
				nodes = append(nodes, Node{CommandName: "ELSE", ConditionTrue: -1})
				generate(depth - 1)
			}
			nodes = append(nodes, Node{CommandName: "ENDIF", ConditionTrue: -1})
		}
		generate(4)
		for range 64 {
			for range random.Intn(3) {
				nodes = append(nodes, Node{CommandName: "ELSEIF", ConstKnown: random.Intn(2) == 0, Constant: random.Intn(2), ConditionTrue: -1})
				generate(2)
			}
			if random.Intn(2) == 0 {
				nodes = append(nodes, Node{CommandName: "ELSE", ConditionTrue: -1})
				generate(2)
			}
			nodes = append(nodes, Node{CommandName: "ENDIF", ConditionTrue: -1})
		}
		nodes = append(nodes, Node{ConditionTrue: -1})
		initial := make([]graph.EdgeSet, len(nodes))
		for i := 0; i+1 < len(nodes); i++ {
			if random.Intn(9) != 0 {
				initial[i].Add(i + 1)
			}
		}
		indexed, ordinary := append([]Node(nil), nodes...), append([]Node(nil), nodes...)
		indexedEdges, ordinaryEdges := make([]graph.EdgeSet, len(nodes)), make([]graph.EdgeSet, len(nodes))
		for i, edge := range initial {
			indexedEdges[i] = graph.NewCFGEdgeSet(edge.Targets()...)
			ordinaryEdges[i] = graph.NewCFGEdgeSet(edge.Targets()...)
		}
		if !applyLinearIfElseEdges(indexed, indexedEdges) {
			t.Fatal("fast path not selected")
		}
		context := NewCFGBuildContext(ordinary, nil, false)
		var stack []cfgOpen
		for i, node := range ordinary {
			command := node.Command()
			if context.CloseStructuredEdge(ordinary, ordinaryEdges, &stack, i, command, nil) {
				continue
			}
			updateStructuredOpen(&stack, i, command)
		}
		for i := range nodes {
			if indexed[i].ConditionTrue != ordinary[i].ConditionTrue || !slices.Equal(indexedEdges[i].Targets(), ordinaryEdges[i].Targets()) {
				t.Fatalf("sample %d node %d: indexed condition %d edges %v, ordinary condition %d edges %v, node %+v", sample, i, indexed[i].ConditionTrue, indexedEdges[i].Targets(), ordinary[i].ConditionTrue, ordinaryEdges[i].Targets(), nodes[i])
			}
		}
	}
}
