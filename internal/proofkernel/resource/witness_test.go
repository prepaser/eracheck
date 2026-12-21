package resource

import (
	"encoding/hex"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

const resourceExistTransfer = "resource-exist"

func TestResourceFamilyIsIndependentFromMutationEffect(t *testing.T) {
	contract := Contract{Effect: "pure-or-read", ResourceFamily: "graphics", Transfer: resourceExistTransfer}
	if family, operation, ok := resourceStateContract(contract); !ok || family != "graphics" || operation != resourceExistTransfer {
		t.Fatalf("resource state contract = %q, %q, %v", family, operation, ok)
	}
	contract.ResourceFamily = "none"
	if _, _, ok := resourceStateContract(contract); ok {
		t.Fatal("missing resource family was accepted")
	}
}

func TestVerifyResourceState(t *testing.T) {
	tests := []struct {
		name string
		w    ResourceStateWitness
		want bool
	}{
		{"map create", ResourceStateWitness{Source: `MAP_CREATE("items")`, Family: "map", Key: "items", Previous: Constant(0), Value: Constant(1)}, true},
		{"map release", ResourceStateWitness{Source: `MAP_RELEASE("items")`, Family: "map", Key: "items", Previous: Constant(1), Value: Constant(0)}, true},
		{"map release command", ResourceStateWitness{Source: `MAP_RELEASE "items"`, Family: "map", Key: "items", Previous: Constant(1), Value: Constant(0)}, true},
		{"map exists", ResourceStateWitness{Source: `MAP_EXIST("items")`, Family: "map", Key: "items", Previous: Constant(1), Value: Constant(1)}, true},
		{"xml numeric create", ResourceStateWitness{Source: `XML_DOCUMENT(7, "<x/>")`, Family: "xml", Key: "7", Previous: Constant(0), Value: Constant(1)}, true},
		{"xml named create", ResourceStateWitness{Source: `XML_DOCUMENT("doc", "<x/>")`, Family: "xml", Key: "doc", Previous: Constant(0), Value: Constant(1)}, true},
		{"xml invalid content type", ResourceStateWitness{Source: `XML_DOCUMENT("doc", 1)`, Family: "xml", Key: "doc", Previous: Constant(0), Value: Constant(1)}, false},
		{"xml named release", ResourceStateWitness{Source: `XML_RELEASE("doc")`, Family: "xml", Key: "doc", Previous: Constant(1), Value: Constant(0)}, true},
		{"xml named exists", ResourceStateWitness{Source: `XML_EXIST("doc")`, Family: "xml", Key: "doc", Previous: Constant(1), Value: Constant(1)}, true},
		{"xml release", ResourceStateWitness{Source: `XML_RELEASE(7)`, Family: "xml", Key: "7", Previous: Constant(1), Value: Constant(0)}, true},
		{"xml exists", ResourceStateWitness{Source: `XML_EXIST(7)`, Family: "xml", Key: "7", Previous: Constant(0), Value: Constant(0)}, true},
		{"datatable create", ResourceStateWitness{Source: `DT_CREATE("table")`, Family: "datatable", Key: "table", Previous: Constant(0), Value: Constant(1)}, true},
		{"datatable release", ResourceStateWitness{Source: `DT_RELEASE("table")`, Family: "datatable", Key: "table", Previous: Constant(1), Value: Constant(0)}, true},
		{"datatable exists", ResourceStateWitness{Source: `DT_EXIST("table")`, Family: "datatable", Key: "table", Previous: Constant(1), Value: Constant(1)}, true},
		{"graphics grouped command", ResourceStateWitness{Source: `GCREATE 3, 1, (1)`, Family: "graphics", Key: "3", Previous: Constant(0), Value: Constant(1)}, true},
		{"xml grouped command", ResourceStateWitness{Source: `XML_DOCUMENT "doc", ("<x/>")`, Family: "xml", Key: "doc", Previous: Constant(0), Value: Constant(1)}, true},
		{"graphics malformed call", ResourceStateWitness{Source: `GCREATE(3,1,1) tail`, Family: "graphics", Key: "3", Previous: Constant(0), Value: Constant(1)}, false},
		{"graphics create", ResourceStateWitness{Source: `GCREATE(3, 1, 1)`, Family: "graphics", Key: "3", Previous: Constant(0), Value: Constant(1)}, true},
		{"graphics create wrong width type", ResourceStateWitness{Source: `GCREATE(3, "image", 1)`, Family: "graphics", Key: "3", Previous: Constant(0), Value: Constant(1)}, false},
		{"graphics release", ResourceStateWitness{Source: `GDISPOSE(3)`, Family: "graphics", Key: "3", Previous: Constant(1), Value: Constant(0)}, true},
		{"graphics exists", ResourceStateWitness{Source: `GCREATED(3)`, Family: "graphics", Key: "3", Previous: Constant(1), Value: Constant(1)}, true},
		{"sprite release", ResourceStateWitness{Source: `SPRITEDISPOSE("asset")`, Family: "sprite", Key: "ASSET", Previous: Constant(1), Value: Constant(0)}, true},
		{"sprite exists", ResourceStateWitness{Source: `SPRITECREATED("asset")`, Family: "sprite", Key: "ASSET", Previous: Constant(0), Value: Constant(0)}, true},
		{"conditional sprite create", ResourceStateWitness{Source: `SPRITECREATE("asset", 0)`, Family: "sprite", Key: "ASSET", Previous: Constant(0), Value: Constant(1)}, false},
		{"assignment source", ResourceStateWitness{Source: `RESULT = MAP_CREATE("items")`, Family: "map", Key: "items", Previous: Constant(0), Value: Constant(1)}, true},
		{"forged family", ResourceStateWitness{Source: `MAP_CREATE("items")`, Family: "xml", Key: "items", Value: Constant(1)}, false},
		{"forged key", ResourceStateWitness{Source: `MAP_CREATE("items")`, Family: "map", Key: "other", Value: Constant(1)}, false},
		{"dynamic key", ResourceStateWitness{Source: `MAP_CREATE(NAME)`, Family: "map", Key: "items", Value: Constant(1)}, false},
		{"wrong arity", ResourceStateWitness{Source: `GCREATE(3, "image")`, Family: "graphics", Key: "3", Value: Constant(1)}, false},
		{"wrong create value", ResourceStateWitness{Source: `MAP_CREATE("items")`, Family: "map", Key: "items", Value: Constant(0)}, false},
		{"wrong release value", ResourceStateWitness{Source: `DT_RELEASE("table")`, Family: "datatable", Key: "table", Value: Constant(1)}, false},
		{"forged exist transition", ResourceStateWitness{Source: `XML_EXIST(7)`, Family: "xml", Key: "7", Previous: Constant(0), Value: Constant(1)}, false},
		{"unknown exist predecessor", ResourceStateWitness{Source: `MAP_EXIST("items")`, Family: "map", Key: "items", Previous: pkvalue.Unknown(), Value: pkvalue.Unknown()}, false},
		{"non resource contract", ResourceStateWitness{Source: `GETNUM(1, 2)`, Family: "graphics", Key: "1", Value: Constant(1)}, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if test.w.Engine == EngineCommon {
				test.w.Engine = pkvalue.EngineEmueraEM
			}
			if got := VerifyResourceState(test.w); got != test.want {
				t.Fatalf("VerifyResourceState(%#v) = %v, want %v", test.w, got, test.want)
			}
		})
	}
}

func TestVerifyResourceStatePreservesSpriteLiteralContent(t *testing.T) {
	tests := []struct {
		name, source, key string
		want              bool
	}{
		{"same spaced ID", `SPRITEDISPOSE(" icon ")`, " ICON ", true},
		{"case insensitive same ID", `SPRITEDISPOSE("Icon")`, "ICON", true},
		{"trimmed ID is different", `SPRITEDISPOSE(" icon ")`, "ICON", false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			witness := ResourceStateWitness{
				Source: test.source, Engine: pkvalue.EngineEmueraEM, Family: "sprite", Key: test.key,
				Previous: Constant(1), Value: Constant(0),
			}
			if got := VerifyResourceState(witness); got != test.want {
				t.Fatalf("VerifyResourceState(%#v) = %v, want %v", witness, got, test.want)
			}
		})
	}
}

func TestVerifyResourceStateCommonProfileStaysUnknown(t *testing.T) {
	witness := ResourceStateWitness{
		Source: `MAP_CREATE("items")`, Engine: EngineCommon, Family: "map", Key: "items", Value: Constant(1),
	}
	if VerifyResourceState(witness) {
		t.Fatal("common profile certified an EM-only resource transition")
	}
}

func TestVerifyResourceStateRejectsSourceMutation(t *testing.T) {
	witness := ResourceStateWitness{
		Source: `MAP_CREATE("items")`, Engine: pkvalue.EngineEmueraEM, Family: "map", Key: "items", Value: Constant(1),
	}
	if !VerifyResourceState(witness) {
		t.Fatal("baseline witness was rejected")
	}
	for _, mutate := range []func(*ResourceStateWitness){
		func(w *ResourceStateWitness) { w.Source = `MAP_RELEASE("items")` },
		func(w *ResourceStateWitness) { w.Source = `MAP_CREATE("other")` },
		func(w *ResourceStateWitness) { w.Source = `MAP_CREATE(1)` },
		func(w *ResourceStateWitness) { w.Source = `MAP_CREATE("items", 1)` },
		func(w *ResourceStateWitness) { w.Family = "sprite" },
		func(w *ResourceStateWitness) { w.Key = "other" },
		func(w *ResourceStateWitness) { w.Value = Constant(0) },
	} {
		mutated := witness
		mutate(&mutated)
		if VerifyResourceState(mutated) {
			t.Fatalf("mutated witness certified: %#v", mutated)
		}
	}
}

func TestVerifyResourceStateBindsFunctionPolicy(t *testing.T) {
	exact := NamePolicy{Variables: policy.NameMatchExact, Functions: policy.NameMatchExact, Labels: policy.NameMatchExact, Configured: true}
	witness := ResourceStateWitness{
		Source: `map_create("items")`, Engine: pkvalue.EngineEmueraEM, NamePolicy: exact,
		Family: "map", Key: "items", Value: Constant(1),
	}
	upper := witness
	upper.Source = `MAP_CREATE("items")`
	if !VerifyResourceState(upper) {
		t.Fatal("matching exact builtin was rejected")
	}
	if VerifyResourceState(witness) {
		t.Fatal("exact function policy folded a resource builtin")
	}
}

func FuzzVerifyResourceStateDoesNotCertifyDynamicMapKeys(f *testing.F) {
	if !VerifyResourceState(ResourceStateWitness{Source: `MAP_CREATE("item")`, Engine: pkvalue.EngineEmueraEM, Family: "map", Key: "item", Value: Constant(1)}) {
		f.Fatal("literal resource key was rejected")
	}
	f.Add("NAME")
	f.Add("item")
	f.Fuzz(func(t *testing.T, value string) {
		if len(value) > 128 {
			t.Skip()
		}
		source := "USER_KEY_" + hex.EncodeToString([]byte(value))
		if len(value)%2 != 0 {
			source = `"item" + ` + source
		}
		if VerifyResourceState(ResourceStateWitness{
			Source: "MAP_CREATE(" + source + ")", Engine: pkvalue.EngineEmueraEM, Family: "map", Key: "item", Value: Constant(1),
		}) {
			t.Fatalf("dynamic key certified: %q", source)
		}
	})
}
