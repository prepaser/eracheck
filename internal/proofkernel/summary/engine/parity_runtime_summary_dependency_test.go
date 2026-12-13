package engine

import (
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	"testing"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func TestSummaryCallDependenciesAcceptsCertifiedPureNestedCall(t *testing.T) {
	callee := SummaryFunction{
		Name: "G", Header: "@G(ARG)", Parameters: []string{"ARG"}, RefParameters: []bool{false},
		CFG: proofCFG("RETURNF ARG"), ClaimEffects: summaryEffectEngine, ClaimMayReturn: true, ClaimExpression: "ARG", ClaimDependencies: []uint64{1}, ClaimPure: true, RequestCapability: true,
	}
	outer := SummaryFunction{
		Name: "F", Header: "@F(ARG)", Parameters: []string{"ARG"}, RefParameters: []bool{false},
		CFG: proofCFG("RETURNF ARG"), ClaimEffects: summaryEffectEngine, ClaimMayReturn: true, ClaimExpression: "ARG", ClaimDependencies: []uint64{1}, ClaimPure: true, RequestCapability: true,
	}
	verified := VerifySummaryClaims([]SummaryFunction{callee, outer}, nil)
	if !verified["G"].Capability.CertifiesPureCall() || !verified["F"].Capability.Valid() {
		t.Fatalf("nested capabilities = %#v", verified)
	}
	facts, ok := SummaryCallDependenciesWithCapabilityRevisions("IF F(G(VALUE)) == 0", verified["F"].Capability, verified["F"].Capability.SourceRevision(), map[string]SummaryCallCapability{
		"G": {Capability: verified["G"].Capability, Revision: verified["G"].Capability.SourceRevision()},
	})
	if !ok || !sameStringList(facts, []string{"VALUE"}) {
		t.Fatalf("nested call facts = %#v, %v", facts, ok)
	}
}

func TestSummaryCallDependenciesRejectsStaleNestedCapability(t *testing.T) {
	callee := SummaryFunction{
		Name: "G", Header: "@G(ARG)", Parameters: []string{"ARG"}, RefParameters: []bool{false},
		CFG: proofCFG("RETURNF ARG"), ClaimEffects: summaryEffectEngine, ClaimMayReturn: true, ClaimExpression: "ARG", ClaimDependencies: []uint64{1}, ClaimPure: true, RequestCapability: true,
	}
	outer := SummaryFunction{
		Name: "F", Header: "@F(ARG)", Parameters: []string{"ARG"}, RefParameters: []bool{false},
		CFG: proofCFG("RETURNF ARG"), ClaimEffects: summaryEffectEngine, ClaimMayReturn: true, ClaimExpression: "ARG", ClaimDependencies: []uint64{1}, ClaimPure: true, RequestCapability: true,
	}
	verified := VerifySummaryClaims([]SummaryFunction{callee, outer}, nil)
	stale := verified["G"].Capability.SourceRevision()
	stale.Identity = "function:OLD"
	_, ok := SummaryCallDependenciesWithCapabilityRevisions("IF F(G(VALUE)) == 0", verified["F"].Capability, verified["F"].Capability.SourceRevision(), map[string]SummaryCallCapability{
		"G": {Capability: verified["G"].Capability, Revision: stale},
	})
	if ok {
		t.Fatal("stale nested capability accepted")
	}
}

func TestSummaryCapabilityExposesCertifiedGlobalDependency(t *testing.T) {
	function := SummaryFunction{
		Name: "VALUE", Header: "@VALUE(ARG)", Parameters: []string{"ARG"}, RefParameters: []bool{false},
		CFG:          graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF G + ARG"}}},
		ClaimEffects: summaryEffectEngine, ClaimMayReturn: true, ClaimExpression: "(G)+(ARG)",
		ClaimDependencies: []uint64{1}, ClaimGlobalDependencies: []string{"G"},
		ClaimPure: true, RequestCapability: true,
		GlobalDeclarations: []proofsource.GlobalDeclaration{testSummaryDeclaration(globalERHOne, "#DIM G")},
	}
	verification := VerifySummaryClaims([]SummaryFunction{function}, nil)[function.Name]
	if !verification.Capability.CertifiesGlobalDependency("G") ||
		verification.Capability.CertifiesGlobalDependency("OTHER") {
		t.Fatalf("global dependency capability = %#v fields=%#x", verification.Capability, verification.Fields)
	}
}
