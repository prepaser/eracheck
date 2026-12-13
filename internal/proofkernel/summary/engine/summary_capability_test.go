package engine

import (
	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	value "github.com/prepaser/eracheck/internal/proofkernel/value"
)

const testEngineAssignment = "RESULT = 1"

func testSummaryCapability(t *testing.T, function SummaryFunction) *SummaryCapability {
	t.Helper()
	function.RequestCapability = true
	verification := VerifySummaryClaims([]SummaryFunction{function}, nil)[function.Name]
	if !verification.Capability.Valid() {
		t.Fatalf("missing %s summary capability: %#v", function.Name, verification)
	}
	return verification.Capability
}

func testEffectCapability(t *testing.T, name, source string, effects uint64, profiles ...value.EngineProfile) *SummaryCapability {
	t.Helper()
	function := SummaryFunction{
		Name: name, Header: "@" + name,
		CFG:          graph.CFGCertificate{Nodes: []graph.Node{{Source: source}}, Profile: functionProfile(profiles...)},
		ClaimEffects: effects, ClaimMayReturn: true,
	}
	if len(profiles) != 0 {
		function.Profile = profiles[0]
	}
	return testSummaryCapability(t, function)
}

func functionProfile(profiles ...value.EngineProfile) value.EngineProfile {
	if len(profiles) != 0 {
		return profiles[0]
	}
	return value.EngineCommon
}

func TestSummaryCapabilityRejectsWrongExternalIdentity(t *testing.T) {
	capability := testEffectCapability(t, "CALLEE", testEngineAssignment, summaryEffectEngine)
	caller := SummaryFunction{
		Name: "CALLER", Header: "@CALLER",
		CFG:          graph.CFGCertificate{Nodes: []graph.Node{{Source: "CALL CALLEE"}, {Source: "RETURN"}}},
		Calls:        map[int][]SummaryCall{0: {{Target: "CALLEE"}}},
		ClaimEffects: summaryEffectEngine, ClaimMayReturn: true,
	}
	if fields := VerifySummaryFields([]SummaryFunction{caller}, map[string]*SummaryCapability{"OTHER": capability})["CALLER"]; fields != 0 {
		t.Fatalf("wrong external identity certified fields %#x", fields)
	}
}

func TestSummaryCapabilityRejectsSourceIdentityMutation(t *testing.T) {
	capability := testEffectCapability(t, "CALLEE", testEngineAssignment, summaryEffectEngine)
	capability.identity = "forged.erb:1"
	if capability.Valid() {
		t.Fatal("mutated source identity retained a valid capability")
	}
	capability = testEffectCapability(t, "CALLEE", testEngineAssignment, summaryEffectEngine)
	capability.sourceHash[0] ^= 1
	if capability.Valid() {
		t.Fatal("mutated source digest retained a valid capability")
	}
}

func TestSummaryCapabilityKeepsUncertifiedCalleeConservative(t *testing.T) {
	callee := SummaryFunction{
		Name: "CALLEE", Header: "@CALLEE",
		RequestCapability: true,
		CFG:               graph.CFGCertificate{Nodes: []graph.Node{{Source: "CALL MISSING"}, {Source: "RETURN"}}},
		Calls:             map[int][]SummaryCall{0: {{Target: "FORGED"}}},
	}
	verification := VerifySummaryClaims([]SummaryFunction{callee}, nil)["CALLEE"]
	if verification.CallClaims || !verification.Capability.Valid() {
		t.Fatalf("uncertified callee capability = %#v", verification)
	}
	caller := SummaryFunction{
		Name: "CALLER", Header: "@CALLER",
		CFG:          graph.CFGCertificate{Nodes: []graph.Node{{Source: "CALL CALLEE"}, {Source: "RETURN"}}},
		Calls:        map[int][]SummaryCall{0: {{Target: "CALLEE"}}},
		ClaimUnknown: summaryUnknownEffects, ClaimWrites: summaryUnknownAllWrites,
		ClaimEffects: summaryEffectEngine, ClaimMayReturn: true,
	}
	result := VerifySummaryClaims([]SummaryFunction{caller}, map[string]*SummaryCapability{"CALLEE": verification.Capability})["CALLER"]
	if !result.CallClaims || result.Fields&SummaryMayReturn == 0 || result.Fields&SummaryCallSafetyFields == SummaryCallSafetyFields {
		t.Fatalf("caller fields through conservative capability = %#v", result)
	}
}
