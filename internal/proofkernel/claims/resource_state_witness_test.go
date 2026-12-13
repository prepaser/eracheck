package claims

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/resource"
)

func TestSpriteResourceKeyBindsProfile(t *testing.T) {
	if key, ok := SpriteResourceKey("icon", EngineEmueraEM); !ok || key != "ICON" {
		t.Fatalf("modern ASCII sprite key: %q %v", key, ok)
	}
	modernI, ok := SpriteResourceKey("I", EngineEmueraEM)
	if !ok {
		t.Fatal("modern sprite key rejected ASCII input")
	}
	modernDotless, ok := SpriteResourceKey("ı", EngineEmueraEM)
	if !ok || modernI == modernDotless {
		t.Fatalf("modern sprite keys collapsed I and dotless i: %q %q", modernI, modernDotless)
	}
	for _, profile := range []EngineProfile{EngineCommon, EngineEmuera1824} {
		if key, ok := SpriteResourceKey("ı", profile); ok {
			t.Fatalf("profile %v certified culture-dependent sprite key %q", profile, key)
		}
		if key, ok := SpriteResourceKey("asset", profile); !ok || key != "ASSET" {
			t.Fatalf("profile %v rejected stable ASCII sprite key: %q %v", profile, key, ok)
		}
		if key, ok := SpriteResourceKey("I", profile); !ok || key != "I" {
			t.Fatalf("profile %v rejected culture-stable uppercase sprite key: %q %v", profile, key, ok)
		}
		if key, ok := SpriteResourceKey("i", profile); ok {
			t.Fatalf("profile %v certified culture-dependent lowercase sprite key as %q", profile, key)
		}
	}
}

const resourceExistTransfer = "resource-exist"

func TestResourceExistContractsSeparateEffectsFromFamilies(t *testing.T) {
	for name, family := range map[string]string{
		"MAP_EXIST": "map", "XML_EXIST": "xml", "DT_EXIST": "datatable",
		"GCREATED": "graphics", "SPRITECREATED": "sprite",
	} {
		contract := VerifierContracts[name]
		if contract.Effect != "pure-or-read" || contract.ResourceFamily != family || contract.Transfer != resourceExistTransfer {
			t.Errorf("%s contract = %#v", name, contract)
		}
	}
}

func TestVerifyResourceStateRejectsAuthenticatedUserShadow(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	authority := shadowAuthority(t, policy, "MAP_CREATE")
	witness := resource.ResourceStateWitness{
		Source: `map_create("items")`, Engine: EngineEmueraEM, NamePolicy: policy, Authority: authority.FunctionAvailability(),
		Family: "map", Key: "items", Value: Constant(1),
	}
	unshadowed := witness
	unshadowed.Authority = nil
	if !resource.VerifyResourceState(unshadowed) {
		t.Fatal("unshadowed builtin was rejected")
	}
	if resource.VerifyResourceState(witness) {
		t.Fatal("authenticated user function shadow acquired resource builtin state")
	}
}

func TestResourceFactLineageBindsExistenceFunctionPolicy(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchExact, Functions: NameMatchExact, Labels: NameMatchExact, Configured: true}
	witness := ResourceFactLineageWitness{
		CFG: CFGCertificate{
			NamePolicy: policy,
			Nodes:      []Node{{Source: `IF map_exist("items")`}, {Source: `PRINTL ok`}, {Source: `ENDIF`}},
		},
		Node: 1, Fact: "$STATE:MAP:items", Value: Constant(1),
		Edges: []ResourceFactEdgeTransition{{From: 0, To: 1, Source: `IF map_exist("items")`, Family: "map", Key: "items", Value: Constant(1)}},
	}
	upper := witness
	upper.CFG.Nodes = append([]Node(nil), witness.CFG.Nodes...)
	upper.Edges = append([]ResourceFactEdgeTransition(nil), witness.Edges...)
	upper.CFG.Nodes[0].Source = `IF MAP_EXIST("items")`
	upper.Edges[0].Source = upper.CFG.Nodes[0].Source
	if !VerifyResourceFactLineage(upper) {
		t.Fatal("matching exact existence builtin was rejected")
	}
	if VerifyResourceFactLineage(witness) {
		t.Fatal("exact function policy folded a resource existence predicate")
	}
}

func TestResourceFactLineageRejectsAuthenticatedUserExistenceShadow(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	authority := shadowAuthority(t, policy, "MAP_EXIST")
	witness := ResourceFactLineageWitness{
		CFG: CFGCertificate{
			NamePolicy: policy, Authority: authority,
			Nodes: []Node{{Source: `IF map_exist("items")`}, {Source: `PRINTL ok`}, {Source: `ENDIF`}},
		},
		Node: 1, Fact: "$STATE:MAP:items", Value: Constant(1),
		Edges: []ResourceFactEdgeTransition{{From: 0, To: 1, Source: `IF map_exist("items")`, Family: "map", Key: "items", Value: Constant(1)}},
	}
	unshadowed := witness
	unshadowed.CFG.Authority = nil
	if !VerifyResourceFactLineage(unshadowed) {
		t.Fatal("unshadowed existence builtin was rejected")
	}
	if VerifyResourceFactLineage(witness) {
		t.Fatal("authenticated user function shadow acquired resource existence state")
	}
}
