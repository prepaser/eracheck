package claims

import (
	"crypto/sha256"
	"fmt"
	"testing"

	source2 "github.com/prepaser/eracheck/internal/proofkernel/source"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	application "github.com/prepaser/eracheck/internal/proofkernel/summary/application"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func TestFormTargetProofBindsEngineProfile(t *testing.T) {
	facts := []FormFact{{Name: "TARGET", Value: String("STOP"), Auth: "source", Present: true}}
	proof := IssueFormTargetProof(FormTargetWitness{
		CFG:  CFGCertificate{Nodes: []Node{{Source: "CALLFORM {TARGET}"}}},
		Node: 0, Target: "STOP", Profile: EngineEmueraEM, Facts: facts,
		Constants: []MutationDeclaration{{Name: "TARGET", Source: `#DIMS CONST TARGET = "STOP"`}},
	})
	if proof == nil {
		t.Fatal("profile-bound FORM proof was not issued")
	}
	if !application.VerifyFormTargetProofWithProfile("{TARGET}", "STOP", proof, EngineEmueraEM) {
		t.Fatal("matching engine profile rejected FORM proof")
	}
	if application.VerifyFormTargetProofWithProfile("{TARGET}", "STOP", proof, EngineEmuera1824) {
		t.Fatal("mismatched engine profile accepted FORM proof")
	}
	if application.VerifyFormTargetProof("{TARGET}", "STOP", proof) {
		t.Fatal("common default verifier accepted engine-specific FORM proof")
	}
}

func TestFormTargetSummaryFactBindsEngineProfile(t *testing.T) {
	policy := defaultNamePolicy()
	syntaxPolicy := SyntaxPolicy{AllowFullWidthSpace: true}
	function := engine.SummaryFunction{
		Name: "VALUE", Header: "@VALUE", Profile: EngineEmueraEM,
		NamePolicy: policy, SyntaxPolicy: syntaxPolicy,
		ReturnDirective: "#FUNCTION", RequestCapability: true,
		ClaimMayReturn: true, ClaimReturn: Constant(1), ClaimPure: true,
		DefinitionIdentity: "/fixture/value.erb:1",
		CFG: graph.CFGCertificate{
			NamePolicy: policy, SyntaxPolicy: syntaxPolicy, Profile: EngineEmueraEM,
			Nodes: []graph.Node{{Source: "#FUNCTION"}, {Source: "RETURNF 1"}},
		},
	}
	function.SourceLines = []source2.FunctionLine{
		{Index: 0, Identity: "/fixture/value.erb:2", EndLine: 2, Source: "#FUNCTION", SHA256: formLineDigest("#FUNCTION"), Active: true},
		{Index: 1, Identity: "/fixture/value.erb:3", EndLine: 3, Source: "RETURNF 1", SHA256: formLineDigest("RETURNF 1"), Active: true},
	}
	function.SourceLineCount = len(function.SourceLines)
	function.DefinitionEndLine = 3
	verified := engine.VerifySummaryClaims([]engine.SummaryFunction{function}, nil)[function.Name]
	if verified.Capability == nil || !verified.Capability.ValidForProfile(EngineEmueraEM) {
		t.Fatal("missing engine-specific summary capability")
	}
	facts := []FormFact{{Name: "$FUNC:VALUE", Value: Constant(1), Auth: "summary", Present: true}}
	base := FormTargetWitness{
		CFG: CFGCertificate{
			NamePolicy: policy, SyntaxPolicy: syntaxPolicy,
			Nodes: []Node{{Source: "CALLFORM {VALUE()}"}},
		},
		Node: 0, Target: "1", Facts: facts,
		Summaries: map[string]SummaryCallCapability{"VALUE": {
			Capability: verified.Capability, Revision: verified.Capability.SourceRevision(),
		}},
	}
	base.Profile = EngineEmueraEM
	if IssueFormTargetProof(base) == nil {
		t.Fatal("matching summary profile rejected FORM proof")
	}
	base.Profile = EngineEmuera1824
	if IssueFormTargetProof(base) != nil {
		t.Fatal("mismatched summary profile accepted FORM proof")
	}
}

func formLineDigest(source string) string {
	digest := sha256.Sum256([]byte(source))
	return fmt.Sprintf("%x", digest)
}
