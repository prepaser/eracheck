package proof

import (
	"testing"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
)

func TestCharacterFactIdentityRejectsAmbiguousKeys(t *testing.T) {
	for _, fact := range []string{"VALUE", "$ARRAY:CFLAG", "$ARRAY:CFLAG:0:0:0", "$ARRAY:CFLAG:-1", "$ARRAY:CFLAG:00", "$ARRAY:CFLAG:x"} {
		if floweval.CharacterArrayIdentityFact(fact) || floweval.RuntimeCharacterImplicit(fact) {
			t.Fatalf("ambiguous identity accepted: %s", fact)
		}
	}
	for _, fact := range []string{"VALUE", "$ARRAY:CFLAG", "$ARRAY::0"} {
		if _, ok := floweval.RuntimeFactArrayBase(fact); ok {
			t.Fatalf("invalid array key accepted: %s", fact)
		}
	}
	if !floweval.RuntimeCharacterImplicit("$ARRAY:CFLAG:0") || floweval.RuntimeCharacterImplicit("$ARRAY:CFLAG:0:0") {
		t.Fatal("implicit and explicit character ranks were confused")
	}
}

func TestRuntimeSelectorBindingRejectsCachedOrPartialSelectorState(t *testing.T) {
	nodes := []flowcfg.Node{cfgPrivateProofNode("TARGET = 0"), cfgPrivateProofNode("TARGET = 1"), cfgPrivateProofNode("IF CFLAG:TARGET:0 != 2")}
	v := runtimeFactLineageVerifier{proof: &flowcertificate.SourceAuthorities{}, nodes: nodes}
	if v.VerifyRuntimeSelectorBinding(2, "$ARRAY:CFLAG:0:0", "TARGET", constant(0)) {
		t.Fatal("stale selector value was accepted after a reaching write")
	}
	if v.VerifyRuntimeSelectorBinding(2, "$ARRAY:CFLAG:0:0", "TARGET", constant(1)) {
		t.Fatal("partial selector state was accepted")
	}
}

func TestRuntimeSelectorBindingRejectsLiteralSelectorAndMutation(t *testing.T) {
	for name, source := range map[string]string{
		"literal": "IF CFLAG:0:0 != 2", "dynamic": "IF CFLAG:TARGET:INDEX != 2", "mutating": "IF CFLAG:TARGET:0 + SETVAR(\"VALUE\", 1) != 2",
	} {
		t.Run(name, func(t *testing.T) {
			nodes := []flowcfg.Node{cfgPrivateProofNode("TARGET = 0"), cfgPrivateProofNode(source)}
			v := runtimeFactLineageVerifier{proof: &flowcertificate.SourceAuthorities{}, nodes: nodes}
			if v.VerifyRuntimeSelectorBinding(1, "$ARRAY:CFLAG:0:0", "TARGET", constant(0)) {
				t.Fatalf("unsafe selector binding was accepted for %q", source)
			}
		})
	}
}
