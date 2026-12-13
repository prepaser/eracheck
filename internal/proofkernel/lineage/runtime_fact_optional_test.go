package lineage

import "testing"

func TestOptionalCallPostRequiresSourceBoundPresence(t *testing.T) {
	function := SummaryFunction{
		Name: "RESET", Header: "@RESET",
		CFG:              CFGCertificate{Nodes: []Node{{Source: "DELALLCHARA"}, {Source: "RETURN"}}},
		CharacterCatalog: CharacterCatalog{Complete: true}, ClaimCharacterCount: Constant(0),
		RequestCapability: true,
	}
	verified := VerifySummaryClaims([]SummaryFunction{function}, nil)["RESET"]
	var post SummaryPostToken
	for _, token := range verified.PostTokens {
		if token.CertifiesCharacterCount("RESET", Constant(0)) {
			post = token
			break
		}
	}
	if !post.Valid() || verified.Capability == nil || !verified.Capability.Valid() {
		t.Fatalf("missing optional-call authorities: %#v", verified)
	}
	revision := post.SourceRevision()
	witness := RuntimeFactCallWitness{
		Site: CallSiteWitness{Source: "TRYCALL RESET", Command: "TRYCALL", Target: "RESET", Optional: true},
		Fact: "CHARANUM", Value: Constant(0), Post: post, Revision: revision,
		PostKind: RuntimeFactCallPostCharacterCount,
		OptionalPresence: &OptionalCallPresenceWitness{
			Target: "RESET", Capability: verified.Capability, Revision: revision,
		},
	}
	if !VerifyRuntimeFactCall(witness) {
		t.Fatal("source-bound optional call post was rejected")
	}
	witness.Site.Command, witness.Site.Source = "TRYCCALL", "TRYCCALL RESET"
	if VerifyRuntimeFactCall(witness) {
		t.Fatal("TRYCCALL was accepted as a definitely-present TRYCALL")
	}
	witness.Site.Command, witness.Site.Source = "TRYCALL", "TRYCALL RESET"
	witness.OptionalPresence = nil
	if VerifyRuntimeFactCall(witness) {
		t.Fatal("optional call without presence proof was accepted")
	}
}
