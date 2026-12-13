package engine

import (
	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func TestLocalSummaryShadowsExternalCapability(t *testing.T) {
	external := SummaryFunction{
		Name: "F", Header: "@F", ReturnDirective: "#FUNCTION", RequestCapability: true,
		CFG:         graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF 0"}}},
		ClaimReturn: Constant(0), ClaimMayReturn: true, ClaimPure: true,
	}
	capability := VerifySummaryClaims([]SummaryFunction{external}, nil)["F"].Capability
	if capability == nil || !capability.Valid() {
		t.Fatal("external capability missing")
	}
	local := external
	local.CFG = graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF 1"}}}
	context := newSummaryVerification([]SummaryFunction{local}, map[string]*SummaryCapability{"F": capability})
	if context.states["F"].returnKnown && context.states["F"].returnValue == Constant(0) {
		t.Fatal("external capability replaced the local summary")
	}
}

func TestExternalCapabilitiesWithNormalizedCollisionAreRejected(t *testing.T) {
	capability := testEffectCapability(t, "F", testEngineAssignment, summaryEffectEngine)
	context := newSummaryVerification([]SummaryFunction{{
		Name: "CALLER", Header: "@CALLER", CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURN"}}},
	}}, map[string]*SummaryCapability{"F": capability, "f": capability})
	if _, imported := context.states["F"]; imported {
		t.Fatal("normalized external capability collision was imported")
	}
}
