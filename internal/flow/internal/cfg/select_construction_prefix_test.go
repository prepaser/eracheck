package cfg

import "testing"

func TestSelectConstructionScopesNestedAndSiblingCases(t *testing.T) {
	nodes := []Node{
		testCFGNode("SELECTCASE 1"),
		testCFGNode("CASE 1"),
		testCFGNode("SELECTCASE 2"),
		testCFGNode(`CASE 2, GETNUM(ITEMPRICE,"KEY",++USER_X)`),
		testCFGNode("ENDSELECT"),
		testCFGNode("SELECTCASE 3"),
		testCFGNode("CASE 3"),
		testCFGNode("ENDSELECT"),
		testCFGNode("ENDSELECT"),
		testCFGNode("SELECTCASE 4"),
		testCFGNode("CASE 4"),
		testCFGNode("IF 1"),
		testCFGNode(`CASE 4, GETNUM(ITEMPRICE,"KEY",++USER_X)`),
		testCFGNode("ENDIF"),
		testCFGNode("ENDSELECT"),
		testCFGNode("SELECTCASE 5"),
		testCFGNode("CASE 5"),
		testCFGNode("ENDSELECT"),
		testCFGNode("RETURN"),
	}
	context := NewCFGBuildContext(nodes, nil, false)
	nodes, edges, _ := BuildFunctionCFGTopologyWithContextIn(nodes, context, nil)
	context.ApplyStructuredEdges(nodes, edges)
	for _, test := range []struct {
		at     int
		mutate bool
	}{{0, true}, {2, true}, {5, false}, {9, true}, {15, false}} {
		if got := nodes[test.at].CaseConstructionMayMutate; got != test.mutate {
			t.Errorf("SELECTCASE at %d: construction mutation = %v, want %v", test.at, got, test.mutate)
		}
	}
}
