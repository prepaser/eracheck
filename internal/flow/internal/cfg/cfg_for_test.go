package cfg

import (
	"testing"

	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
)

func TestCFGSkipsStaticallyEmptyForBody(t *testing.T) {
	nodes := make([]Node, 0, 4)
	for _, source := range []string{"FOR I, 1, 1", "PRINTL unreachable", "NEXT", "RETURN"} {
		nodes = append(nodes, testCFGNode(source))
	}
	compiled := CompileFunctionWithOptions(nodes, nil, nil, false, "")
	reachable := flowgraph.ReachableCFGNodes(compiled.Edges)
	if len(reachable) < 5 || !reachable[0] || reachable[1] || reachable[2] || !reachable[3] || reachable[4] {
		t.Fatalf("empty FOR reachability = %v", reachable)
	}
}

func TestCFGKeepsExplicitGotoIntoEmptyForBody(t *testing.T) {
	nodes := make([]Node, 0, 6)
	for _, source := range []string{"GOTO BODY", "FOR I, 1, 1", "$BODY", "PRINTL reachable", "NEXT", "RETURN"} {
		nodes = append(nodes, testCFGNode(source))
	}
	compiled := CompileFunctionWithOptions(nodes, nil, nil, false, "")
	reachable := flowgraph.ReachableCFGNodes(compiled.Edges)
	for index := range 6 {
		if !reachable[index] {
			t.Fatalf("explicit jump lost node %d: %v", index, reachable)
		}
	}
}

func TestCFGSkipsStaticallyEmptyArrayCounterBody(t *testing.T) {
	nodes := make([]Node, 0, 4)
	for _, source := range []string{"FOR A:0, 1, 1", "PRINTL unreachable", "NEXT", "RETURN"} {
		nodes = append(nodes, testCFGNode(source))
	}
	compiled := CompileFunctionWithOptions(nodes, nil, nil, false, "")
	reachable := flowgraph.ReachableCFGNodes(compiled.Edges)
	if len(reachable) < 5 || !reachable[0] || reachable[1] || reachable[2] || !reachable[3] || reachable[4] {
		t.Fatalf("empty array-counter FOR reachability = %v", reachable)
	}
}
