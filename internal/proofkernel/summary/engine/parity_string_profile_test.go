package engine

import (
	contracts "github.com/prepaser/eracheck/internal/proofkernel/contracts"
	expr "github.com/prepaser/eracheck/internal/proofkernel/expr"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	"testing"

	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestSummaryProfileChangesRevisionAndCapabilityContext(t *testing.T) {
	common := SummaryFunction{
		Name: "F", Header: "@F", RequestCapability: true,
		CFG:          graph.CFGCertificate{Nodes: []graph.Node{{Source: "RESULT = 1"}}},
		ClaimEffects: summaryEffectEngine, ClaimMayReturn: true,
	}
	em := common
	em.Profile = value2.EngineEmueraEM
	em.CFG.Profile = em.Profile
	if SummaryFunctionRevision(common) == SummaryFunctionRevision(em) {
		t.Fatal("summary revision ignored runtime profile")
	}
	commonClaim := VerifySummaryClaims([]SummaryFunction{common}, nil)["F"]
	emClaim := VerifySummaryClaims([]SummaryFunction{em}, nil)["F"]
	if commonClaim.Capability == nil || emClaim.Capability == nil ||
		commonClaim.Capability.Profile() != value2.EngineCommon || emClaim.Capability.Profile() != value2.EngineEmueraEM {
		t.Fatalf("capability profiles = %v, %v", commonClaim.Capability, emClaim.Capability)
	}
	if !commonClaim.Capability.ValidForProfile(value2.EngineCommon) ||
		commonClaim.Capability.ValidForProfile(value2.EngineEmueraEM) ||
		!emClaim.Capability.ValidForProfile(value2.EngineEmueraEM) ||
		emClaim.Capability.ValidForProfile(value2.EngineCommon) {
		t.Fatal("summary capability profile check accepted a cross-profile binding")
	}
	if commonClaim.Capability.ValidFor(em) || emClaim.Capability.ValidFor(common) {
		t.Fatal("summary capability crossed runtime profiles")
	}
}

func TestParameterizedSummaryApplicationUsesEngineProfileForCase(t *testing.T) {
	for _, test := range []struct {
		name    string
		profile value2.EngineProfile
		tracked bool
	}{
		{"common", value2.EngineCommon, false},
		{"1824", value2.EngineEmuera1824, false},
		{"EM", value2.EngineEmueraEM, true},
	} {
		function := SummaryFunction{
			Name: "UP", Header: "@UP(ARG)", Profile: test.profile,
			Parameters: []string{"ARG"}, RefParameters: []bool{false}, StringReturn: true,
			Declarations:      []string{"#DIMS ARG"},
			RequestCapability: true,
			CFG:               graph.CFGCertificate{Profile: test.profile, Nodes: []graph.Node{{Source: "RETURNF TOUPPER(ARG)"}}},
			ClaimExpression:   "TOUPPER(ARG)", ClaimDependencies: []uint64{1}, ClaimMayReturn: true, ClaimPure: true,
		}
		cap := VerifySummaryClaims([]SummaryFunction{function}, nil)["UP"].Capability
		if cap == nil || !cap.Valid() {
			t.Fatalf("%s profile fixture capability missing: %#v", test.name, cap)
		}
		certificate := expr.ExprCertificate{
			Nodes: []expr.ExprNode{{},
				{Kind: expr.ExprString, Provenance: expr.LiteralProvenance, Symbol: "i"},
				{Kind: expr.ExprCall, Provenance: expr.SummaryProvenance, Symbol: "UP", First: 0, Count: 1},
			},
			Args: []uint32{1}, Root: 2, Source: `UP("i")`, Profile: test.profile,
			Contracts: contracts.VerifierContracts, UseVerifierContracts: true,
			Summaries: summaryApplicationFacts{"UP": {Capability: cap, Revision: cap.SourceRevision()}},
		}
		value, valid := Verify(certificate)
		if test.tracked && (!valid || value != String("I")) || !test.tracked && value.Tracked() {
			t.Fatalf("%s summary case = %#v, %t; tracked=%t want %t", test.name, value, valid, value.Tracked(), test.tracked)
		}
	}
}
