package cfg

import (
	"testing"

	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func tryNamespaceReachable(edges []flowgraph.EdgeSet) []bool {
	reached := make([]bool, len(edges))
	work := []int{0}
	for len(work) > 0 {
		at := work[len(work)-1]
		work = work[:len(work)-1]
		if at < 0 || at >= len(edges) || reached[at] {
			continue
		}
		reached[at] = true
		for i := 0; i < edges[at].Len(); i++ {
			work = append(work, edges[at].At(i))
		}
	}
	return reached
}

func TestStructuredTryCatchSeparatesFunctionAndLabelNamespaces(t *testing.T) {
	for _, test := range []struct {
		name, command string
		policy        pkpolicy.NamePolicy
		fallback      int
	}{
		{"call-fold-label-exact", "TRYCCALL Foo", pkpolicy.NamePolicy{Functions: pkpolicy.NameMatchFold, Labels: pkpolicy.NameMatchExact, Variables: pkpolicy.NameMatchFold, Configured: true}, 3},
		{"call-exact-label-fold", "TRYCCALL Foo", pkpolicy.NamePolicy{Functions: pkpolicy.NameMatchExact, Labels: pkpolicy.NameMatchFold, Variables: pkpolicy.NameMatchExact, Configured: true}, 3},
		{"goto-label-fold-function-exact", "TRYCGOTO Foo", pkpolicy.NamePolicy{Functions: pkpolicy.NameMatchExact, Labels: pkpolicy.NameMatchFold, Variables: pkpolicy.NameMatchFold, Configured: true}, 3},
		{"goto-label-exact-function-fold", "TRYCGOTO Foo", pkpolicy.NamePolicy{Functions: pkpolicy.NameMatchFold, Labels: pkpolicy.NameMatchExact, Variables: pkpolicy.NameMatchExact, Configured: true}, 3},
	} {
		t.Run(test.name, func(t *testing.T) {
			nodes := []Node{testCFGNode(test.command), testCFGNode("PRINTL success"), testCFGNode("CATCH"), testCFGNode("PRINTL fallback"), testCFGNode("ENDCATCH"), testCFGNode("$FOO"), testCFGNode("RETURN")}
			context := NewCFGBuildContext(nodes, map[string]bool{"FOO": true}, false, test.policy)
			nodes, edges, _ := buildFunctionCFGTopologyWithContext(nodes, context)
			context.ApplyStructuredEdges(nodes, edges)
			reachable := tryNamespaceReachable(edges)
			wantFallback := test.policy.Functions != pkpolicy.NameMatchFold
			if test.command == "TRYCGOTO Foo" {
				wantFallback = false
				if reachable[1] != (test.policy.Labels == pkpolicy.NameMatchExact) {
					t.Fatalf("unexpected GOTO fallthrough: %v", reachable)
				}
			}
			if reachable[test.fallback] != wantFallback {
				t.Fatalf("fallback reachable=%v, want %v: %v", reachable[test.fallback], wantFallback, reachable)
			}
		})
	}
}

func TestCatchGotoFallsThroughOnlyForMissingLabel(t *testing.T) {
	for _, target := range []string{"MISSING", "DEST"} {
		nodes := []Node{}
		for _, source := range []string{"TRYCGOTO " + target, "$OTHER", "PRINTL first", "CATCH", "PRINTL fallback", "ENDCATCH", "RETURN", "$DEST", "PRINTL target", "RETURN"} {
			nodes = append(nodes, testCFGNode(source))
		}
		context := NewCFGBuildContext(nodes, nil, true)
		nodes, edges, _ := buildFunctionCFGTopologyWithContext(nodes, context)
		context.ApplyStructuredEdges(nodes, edges)
		reachable := tryNamespaceReachable(edges)
		if reachable[2] != (target == "MISSING") || reachable[4] || reachable[8] != (target == "DEST") {
			t.Errorf("target=%s reachability=%v", target, reachable)
		}
	}
}
