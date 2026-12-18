package cfg

import (
	"testing"

	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestStructuredLabelIndex(t *testing.T) {
	fold := pkpolicy.NamePolicy{Variables: pkpolicy.NameMatchFold, Functions: pkpolicy.NameMatchFold, Labels: pkpolicy.NameMatchFold, CultureSensitive: true, Configured: true}
	uncertain := testCFGNode("$OTHER")
	uncertain.UncertainOperands = true
	tests := []struct {
		name                                 string
		nodes                                []Node
		target                               string
		index                                int
		found, ambiguous, declared, definite bool
	}{
		{"definite", []Node{testCFGNode("$OTHER"), testCFGNode("$TARGET")}, "TARGET", 1, true, false, true, true},
		{"conditional first", []Node{{CommandName: "PPIF"}, testCFGNode("$TARGET"), {CommandName: "PPENDIF"}, testCFGNode("$TARGET")}, "TARGET", 1, false, true, true, true},
		{"definite first", []Node{testCFGNode("$TARGET"), {CommandName: "PPIF"}, testCFGNode("$TARGET"), {CommandName: "PPENDIF"}}, "TARGET", 0, true, false, true, true},
		{"culture possible", []Node{testCFGNode("$item")}, "İTEM", 0, false, true, true, false},
		{"unknown first", []Node{uncertain, testCFGNode("$TARGET")}, "TARGET", 0, false, true, true, true},
		{"missing", []Node{testCFGNode("$OTHER")}, "TARGET", 0, false, false, false, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx := NewCFGBuildContext(test.nodes, nil, false, fold)
			index, found, ambiguous := ctx.tryListLabelTarget(test.target)
			if index != test.index || found != test.found || ambiguous != test.ambiguous {
				t.Fatalf("list = %d, %t, %t", index, found, ambiguous)
			}
			var targets flowgraph.EdgeSet
			definite := ctx.addLabelTargets(&targets, test.target)
			declared := targets.Len() != 0
			if definite != test.definite || declared != test.declared {
				t.Fatalf("catch = %t, %t", definite, declared)
			}
		})
	}
}
