package cfg

import (
	"slices"
	"testing"
)

func TestTryGotoListUsesFunctionLabelIndex(t *testing.T) {
	nodes := []Node{
		testCFGNode("TRYGOTOLIST"),
		testCFGNode("FUNC FIRST"),
		testCFGNode("ENDFUNC"),
		testCFGNode("RETURN"),
		testCFGNode("$FIRST"),
		testCFGNode("PRINTL first"),
		testCFGNode("$SECOND"),
	}
	context := NewCFGBuildContext(nodes, nil, false)
	nodes, edges, _ := buildFunctionCFGTopologyWithContext(nodes, context)
	context.ApplyStructuredEdges(nodes, edges)
	got := edges[0].Targets()
	slices.Sort(got)
	if want := []int{4}; !slices.Equal(got, want) {
		t.Fatalf("TRYGOTOLIST edges = %v, want %v", got, want)
	}
}
