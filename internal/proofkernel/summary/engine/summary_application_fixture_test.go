package engine

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func parameterizedApplicationFixture(name string) SummaryCallCapability {
	function := SummaryFunction{Name: name, Header: "@" + name + "(ARG = 100)", RequestCapability: true,
		Parameters: []string{"ARG"}, RefParameters: []bool{false},
		CFG:             graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF ARG"}}},
		ClaimExpression: "ARG", ClaimDependencies: []uint64{1}, ClaimMayReturn: true, ClaimPure: true}
	cap := VerifySummaryClaims([]SummaryFunction{function}, nil)[name].Capability
	return SummaryCallCapability{Capability: cap, Revision: cap.SourceRevision()}
}

type summaryApplicationFacts map[string]SummaryCallCapability

func (facts summaryApplicationFacts) LookupSummary(name string) (SummaryCallCapability, bool) {
	value, ok := facts[name]
	return value, ok
}

func (facts summaryApplicationFacts) LookupSummaryProof(name string) (evidence.SummaryCallProof, bool) {
	value, ok := facts[name]
	if !ok || !value.ValidRevision() {
		return evidence.SummaryCallProof{}, false
	}
	proof := value.CallProof()
	return proof, proof.Valid()
}

func applicationCapability(t *testing.T, function SummaryFunction) SummaryCallCapability {
	t.Helper()
	function.RequestCapability = true
	cap := VerifySummaryClaims([]SummaryFunction{function}, nil)[function.Name].Capability
	if !cap.Valid() {
		t.Fatal("fixture capability was not issued")
	}
	return SummaryCallCapability{Capability: cap, Revision: cap.SourceRevision()}
}
