package lineage

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func TestNestedIncrementBindsItsSourceOccurrence(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	source := "PRINTV ++USER_X"
	lines := []string{"@MAIN", "#DIM USER_X", "USER_X=0", "SKIPDISP 0", source, "SKIPDISP 1", source, "RETURN"}
	authority, _ := dynamicMethodAuthority(t, policy, lines, nil)
	shadow, ok := authority.IssueFunctionShadowAuthority()
	if !ok {
		t.Fatal("missing shadow authority")
	}
	function, ok := engine.CurrentSourceFunction(authority, "MAIN")
	if !ok {
		t.Fatal("missing source function")
	}
	var occurrences []int
	for index, node := range function.CFG.Nodes {
		if node.Source == source {
			occurrences = append(occurrences, index)
		}
	}
	if len(occurrences) != 2 {
		t.Fatalf("unexpected source nodes: %+v", function.CFG.Nodes)
	}
	statement := RuntimeStatementPreservationWitness{Source: source, Fact: "USER_X", NamePolicy: policy, Profile: EngineEmueraEM,
		Authority: authority, FunctionShadowAuthority: &shadow, Declarations: []MutationDeclaration{{Name: "USER_X", Source: "#DIM USER_X"}}}
	proof := RuntimeFactWitness{Kind: RuntimeFactNestedIncrement, Source: source, Fact: "USER_X", Target: "USER_X", Previous: Constant(0), Value: Constant(1),
		NamePolicy: policy, FunctionIdentity: function.CFG.FunctionIdentity, FunctionOwner: "MAIN",
		NestedIncrement: &RuntimeNestedIncrementWitness{Statement: statement, SourceCFG: &function.CFG, SourceNode: occurrences[0]}}
	if !VerifyRuntimeFact(proof) {
		t.Fatal("displayed occurrence was not certified")
	}
	proof.NestedIncrement.SourceNode = occurrences[1]
	if VerifyRuntimeFact(proof) {
		t.Fatal("skipped occurrence was certified as displayed")
	}
	proof.NestedIncrement.SourceNode = occurrences[0]
	transition := RuntimeFactTransition{Node: occurrences[1], Witness: proof}
	if runtimeFactTransitionContextCompatible(transition, function.CFG) {
		t.Fatal("witness was accepted for a different source occurrence")
	}
	forged := function.CFG
	forged.Nodes = append([]Node(nil), forged.Nodes...)
	forged.Nodes[occurrences[0]-1].Source = "SKIPDISP 1"
	proof.NestedIncrement.SourceCFG = &forged
	if VerifyRuntimeFact(proof) {
		t.Fatal("modified source graph was accepted")
	}
}

func TestNestedIncrementKeepsDisplayStateAcrossOutput(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	source := "PRINTV ++USER_X"
	lines := []string{"@MAIN", "#DIM USER_X", "SKIPDISP 0", source, source, "RETURN"}
	authority, _ := dynamicMethodAuthority(t, policy, lines, nil)
	shadow, ok := authority.IssueFunctionShadowAuthority()
	if !ok {
		t.Fatal("missing shadow authority")
	}
	function, ok := engine.CurrentSourceFunction(authority, "MAIN")
	if !ok {
		t.Fatal("missing source function")
	}
	statement := RuntimeStatementPreservationWitness{Source: source, Fact: "USER_X", NamePolicy: policy, Profile: EngineEmueraEM,
		Authority: authority, FunctionShadowAuthority: &shadow, Declarations: []MutationDeclaration{{Name: "USER_X", Source: "#DIM USER_X"}}}
	for index, node := range function.CFG.Nodes {
		if node.Source != source {
			continue
		}
		proof := RuntimeFactWitness{Kind: RuntimeFactNestedIncrement, Source: source, Fact: "USER_X", Target: "USER_X", Previous: Constant(0), Value: Constant(1),
			NamePolicy: policy, FunctionIdentity: function.CFG.FunctionIdentity, FunctionOwner: "MAIN",
			NestedIncrement: &RuntimeNestedIncrementWitness{Statement: statement, SourceCFG: &function.CFG, SourceNode: index}}
		if !VerifyRuntimeFact(proof) {
			t.Fatalf("displayed occurrence %d was not certified", index)
		}
	}
}
