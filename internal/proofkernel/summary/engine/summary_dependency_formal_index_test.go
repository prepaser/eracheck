package engine

import (
	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func TestSummaryCallDependenciesEmitsFormalIndexWitness(t *testing.T) {
	function := SummaryFunction{
		Name: "F", Header: "@F(INPUT, INDEX)", Parameters: []string{"INPUT", "INDEX"},
		RefParameters: []bool{true, false}, Declarations: []string{"#DIM REF INPUT, 0, 0", "#DIM INDEX"},
		CFG:             graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF INPUT:INDEX:1"}}},
		ClaimExpression: "INPUT:INDEX:1", ClaimDependencies: []uint64{3}, ClaimPure: true,
		ClaimMayReturn: true, RequestCapability: true,
	}
	verified := VerifySummaryClaims([]SummaryFunction{function}, nil)["F"]
	if verified.Capability == nil {
		t.Fatal("formal-index summary capability was not issued")
	}
	facts, ok := SummaryCallDependenciesWithCapabilityRevisions(
		"IF F(TABLE, INDEX) == 0", verified.Capability, verified.Capability.SourceRevision(), nil,
	)
	want := "$ARRAY:TABLE:$INDEXEXPR:6e353a494e4445583b:1"
	if !ok || !sameStringList(facts, []string{want, "INDEX"}) {
		t.Fatalf("formal-index dependency witness = %#v, %v", facts, ok)
	}
}

func TestSummaryCallDependenciesEmitsExactElementFormalIndexWitness(t *testing.T) {
	function := SummaryFunction{
		Name: "F", Header: "@F(INPUT, INDEX)", Parameters: []string{"INPUT", "INDEX"},
		RefParameters: []bool{true, false}, Declarations: []string{"#DIM REF INPUT, 0, 0", "#DIM INDEX"},
		CFG:             graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF INPUT:INDEX:1"}}},
		ClaimExpression: "INPUT:INDEX:1", ClaimDependencies: []uint64{3}, ClaimPure: true,
		ClaimMayReturn: true, RequestCapability: true,
	}
	verified := VerifySummaryClaims([]SummaryFunction{function}, nil)["F"]
	facts, ok := SummaryCallDependenciesWithCapabilityRevisions(
		"IF F(TABLE, INDEX:0) == 0", verified.Capability, verified.Capability.SourceRevision(), nil,
	)
	want := "$ARRAY:TABLE:$INDEXEXPR:6e31343a2441525241593a494e4445583a303b:1"
	if !ok || !sameStringList(facts, []string{"$ARRAY:INDEX:0", want}) {
		t.Fatalf("exact-element formal-index dependency witness = %#v, %v", facts, ok)
	}
}
