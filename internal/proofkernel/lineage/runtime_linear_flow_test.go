package lineage

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func TestRuntimeStraightLineEdgesAuthenticateIncomingPaths(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	for _, conditional := range []bool{false, true} {
		lines := []string{"@MAIN", "#DIM USER_I", "USER_I=1"}
		if conditional {
			lines = append(lines, "SIF RAND:2")
		}
		lines = append(lines, "SKIPDISP USER_I", "SKIPDISP USER_I", "RETURN")
		authority, _ := dynamicMethodAuthority(t, policy, lines, nil)
		function, ok := engine.CurrentSourceFunction(authority, "MAIN")
		if !ok {
			t.Fatal("missing source function")
		}
		first := -1
		for index, node := range function.CFG.Nodes {
			if node.Source == "SKIPDISP USER_I" {
				first = index
				break
			}
		}
		edges := RuntimeStraightLineEdges(function.CFG)
		if first < 0 || first >= len(edges) || edges[first] == conditional {
			t.Fatalf("conditional=%t first=%d edges=%v", conditional, first, edges)
		}
		forged := function.CFG
		forged.Nodes = append([]Node(nil), forged.Nodes...)
		forged.Nodes[first].Source = "SKIPDISP 0"
		if RuntimeStraightLineEdges(forged) != nil {
			t.Fatal("modified source graph was accepted")
		}
	}
}
