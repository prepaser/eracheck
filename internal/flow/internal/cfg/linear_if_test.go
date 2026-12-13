package cfg

import (
	"math/rand"
	"slices"
	"testing"

	"github.com/prepaser/eracheck/internal/flow/internal/graph"
)

func TestLinearIfEdgesMatchOrdinaryConstruction(t *testing.T) {
	random := rand.New(rand.NewSource(52))
	for sample := range 1000 {
		nodes := make([]Node, 0, 300)
		for range 64 {
			nodes = append(nodes, Node{CommandName: "IF", ConstKnown: random.Intn(2) == 0, Constant: random.Intn(2), ConditionTrue: -1})
		}
		depth := 64
		for range 128 {
			switch random.Intn(4) {
			case 0:
				nodes = append(nodes, Node{CommandName: "IF", ConstKnown: random.Intn(2) == 0, Constant: random.Intn(2), ConditionTrue: -1})
				depth++
			case 1:
				if depth > 1 {
					nodes = append(nodes, Node{CommandName: "ENDIF", ConditionTrue: -1})
					depth--
				}
			default:
				nodes = append(nodes, Node{CommandName: "PRINTL", ConditionTrue: -1})
			}
		}
		for range depth {
			nodes = append(nodes, Node{CommandName: "ENDIF", ConditionTrue: -1})
		}
		nodes = append(nodes, Node{ConditionTrue: -1})
		initial := make([]graph.EdgeSet, len(nodes))
		for i := 0; i+1 < len(nodes); i++ {
			if random.Intn(9) != 0 {
				initial[i].Add(i + 1)
			}
		}
		indexed := append([]Node(nil), nodes...)
		ordinary := append([]Node(nil), nodes...)
		indexedEdges := make([]graph.EdgeSet, len(initial))
		ordinaryEdges := make([]graph.EdgeSet, len(initial))
		for i, edge := range initial {
			indexedEdges[i] = graph.NewCFGEdgeSet(edge.Targets()...)
			ordinaryEdges[i] = graph.NewCFGEdgeSet(edge.Targets()...)
		}
		if !applyLinearIfEdges(indexed, indexedEdges) {
			t.Fatal("deep linear IF function did not use the fast path")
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
			if indexed[i].ConditionTrue != ordinary[i].ConditionTrue ||
				!slices.Equal(indexedEdges[i].Targets(), ordinaryEdges[i].Targets()) {
				t.Fatalf("sample %d node %d: indexed condition %d edges %v, ordinary condition %d edges %v, initial %v, node %+v, near %+v",
					sample, i, indexed[i].ConditionTrue, indexedEdges[i].Targets(),
					ordinary[i].ConditionTrue, ordinaryEdges[i].Targets(), initial[i].Targets(), nodes[i], nodes[max(0, i-2):min(len(nodes), i+5)])
			}
		}
	}
}

func TestLinearIfEdgesRejectsNonlinearCases(t *testing.T) {
	for _, mutation := range []string{"ELSE", "ELSEIF", "DO", "LOOP", "SELECTCASE", "ENDSELECT"} {
		nodes := make([]Node, 0, 131)
		for range 64 {
			nodes = append(nodes, Node{CommandName: "IF"})
		}
		nodes = append(nodes, Node{CommandName: mutation})
		for range 64 {
			nodes = append(nodes, Node{CommandName: "ENDIF"})
		}
		nodes = append(nodes, Node{})
		edges := make([]graph.EdgeSet, len(nodes))
		for i := 0; i+1 < len(nodes); i++ {
			edges[i].Add(i + 1)
		}
		if applyLinearIfEdges(nodes, edges) {
			t.Fatalf("%s was admitted to the linear IF path", mutation)
		}
	}
}
