package lineage

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func TestTerminalOutputPreservationBindsDivisorAndOccurrence(t *testing.T) {
	policy := NamePolicy{Configured: true, Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold}
	const output = "PRINTV ++USER_W,1/USER_Z"
	lines := []string{"@MAIN", "#DIM USER_W", "#DIM USER_Z", "USER_Z=0", output, "RETURN"}
	authority, _ := dynamicMethodAuthority(t, policy, lines, nil)
	function, ok := engine.CurrentSourceFunction(authority, "MAIN")
	if !ok {
		t.Fatal("missing source function")
	}
	indexes := map[string]int{}
	for index, node := range function.CFG.Nodes {
		indexes[node.Source] = index
	}
	input := RuntimeFactLineageWitness{
		CFG: function.CFG, Node: indexes[output], Fact: "USER_Z", Value: Constant(0),
		Transitions: []RuntimeFactTransition{{
			Node: indexes["USER_Z=0"],
			Witness: RuntimeFactWitness{
				Kind: RuntimeFactDirectAssignment, Source: "USER_Z=0", Fact: "USER_Z", Target: "USER_Z",
				Value: Constant(0), NamePolicy: policy, Declarations: []MutationDeclaration{{Name: "USER_Z", Source: "#DIM USER_Z"}},
			},
		}},
	}
	w := RuntimeStatementPreservationWitness{
		Source: output, SourceNode: indexes[output], FunctionOwner: "MAIN", Fact: "USER_W", NamePolicy: policy,
		SyntaxPolicy: function.CFG.SyntaxPolicy, Declarations: []MutationDeclaration{{Name: "USER_W", Source: "#DIM USER_W"}, {Name: "USER_Z", Source: "#DIM USER_Z"}},
		TerminalOutputDivisor: &input,
	}
	if got := VerifyRuntimeStatementPreservationWithCFG(w, function.CFG); !got.Certified {
		t.Fatalf("terminal output rejected: %+v", got)
	}
	input.Value = Constant(1)
	if VerifyRuntimeStatementPreservationWithCFG(w, function.CFG).Certified {
		t.Fatal("nonzero divisor accepted")
	}
	input.Value = Constant(0)
	input.Node--
	if VerifyRuntimeStatementPreservationWithCFG(w, function.CFG).Certified {
		t.Fatal("foreign occurrence accepted")
	}
	input.Node++
	w.Fact = "USER_Z"
	w.Authority, w.Profile, w.outputCFG = authority, function.CFG.Profile, &function.CFG
	if runtimeTerminalOutputPreserves(w) {
		t.Fatal("increment of the divisor was treated as a guaranteed failure")
	}
	w.Fact = "USER_W"
	w.Declarations[1].Source = "#DIM REF USER_Z"
	if runtimeTerminalOutputPreserves(w) {
		t.Fatal("reference divisor was treated as disjoint")
	}
}
