package lineage

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestRuntimeFactCanonicalizationPreservesIndexSeparators(t *testing.T) {
	for _, mode := range []NameMatch{NameMatchExact, NameMatchFold} {
		policy := NamePolicy{Configured: true, Variables: mode}
		for _, test := range []struct{ source, exact, folded string }{
			{"$ARRAY:a", "$ARRAY:a", "$ARRAY:A"},
			{"$ARRAY:a:0", "$ARRAY:a:0", "$ARRAY:A:0"},
			{"$ARRAY:a:0:1", "$ARRAY:a:0:1", "$ARRAY:A:0:1"},
			{"$ARRAY:a0", "$ARRAY:a0", "$ARRAY:A0"},
		} {
			want := test.exact
			if mode == NameMatchFold {
				want = test.folded
			}
			if got := canonicalRuntimeFactLineageWithPolicy(test.source, policy); got != want {
				t.Errorf("mode=%v: %q = %q, want %q", mode, test.source, got, want)
			}
		}
	}
}

func TestVerifyRuntimeFact(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	declarations := []MutationDeclaration{{Name: "VALUE", Source: "#DIM VALUE"}}
	catalog := CharacterCatalog{
		Complete: true,
		Sources: []CharacterCatalogSource{{
			Identity: "CSV/Chara1.csv", Source: "NO,1\nCFLAG,0,0\n", SHA256: "",
		}},
	}
	digest := sha256.Sum256([]byte(catalog.Sources[0].Source))
	catalog.Sources[0].SHA256 = hex.EncodeToString(digest[:])
	for _, test := range []struct {
		name string
		w    RuntimeFactWitness
		want bool
	}{
		{"assignment", RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: "VALUE = 2", Fact: "VALUE", Target: "VALUE", Value: Constant(2), Declarations: declarations}, true},
		{"exact names reject forged source spelling", RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: "value = 2", Fact: "VALUE", Target: "VALUE", Value: Constant(2), Declarations: declarations, NamePolicy: NamePolicy{Variables: NameMatchExact, Functions: NameMatchExact, Labels: NameMatchExact, Configured: true}}, false},
		{"array assignment", RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: "TABLE:1 = 2", Fact: "$ARRAY:TABLE:1", Target: "TABLE:1", Value: Constant(2), Declarations: []MutationDeclaration{{Name: "TABLE", Source: "#DIM TABLE, 2"}}}, true},
		{"forged array element", RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: "TABLE:1 = 2", Fact: "$ARRAY:TABLE:0", Target: "TABLE:1", Value: Constant(2), Declarations: []MutationDeclaration{{Name: "TABLE", Source: "#DIM TABLE, 2"}}}, false},
		{"unary assignment", RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: "VALUE = -1", Fact: "VALUE", Target: "VALUE", Value: Constant(-1), Declarations: declarations}, true},
		{"compound assignment", RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: "VALUE += 2", Fact: "VALUE", Target: "VALUE", Previous: Constant(1), Value: Constant(3), Declarations: declarations}, true},
		{"increment", RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: "VALUE ++", Fact: "VALUE", Target: "VALUE", Previous: Constant(1), Value: Constant(2), Declarations: declarations}, true},
		{"forged compound input", RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: "VALUE += 2", Fact: "VALUE", Target: "VALUE", Previous: Constant(0), Value: Constant(3), Declarations: declarations}, false},
		{"forged assignment value", RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: "VALUE = 2", Fact: "VALUE", Target: "VALUE", Value: Constant(3), Declarations: declarations}, false},
		{"qualified local array assignment", RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: "ARG@MAIN:0 = 1", Fact: "$ARRAY:ARG:0", Target: "ARG@MAIN:0", Value: Constant(1), FunctionIdentity: "fixture.erb:1:@MAIN", FunctionOwner: "MAIN", NamePolicy: policy}, true},
		{"qualified local wrong value type", RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: `ARG@MAIN:0 = "wrong"`, Fact: "$ARRAY:ARG:0", Target: "ARG@MAIN:0", Value: String("wrong"), FunctionIdentity: "fixture.erb:1:@MAIN", FunctionOwner: "MAIN", NamePolicy: policy}, false},
		{"qualified local wrong rank", RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: "ARG@MAIN:0:0 = 1", Fact: "$ARRAY:ARG:0:0", Target: "ARG@MAIN:0:0", Value: Constant(1), FunctionIdentity: "fixture.erb:1:@MAIN", FunctionOwner: "MAIN", NamePolicy: policy}, false},
		{"qualified local foreign owner", RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: "ARG@OTHER:0 = 1", Fact: "$ARRAY:ARG@OTHER:0", Target: "ARG@OTHER:0", Value: Constant(1), FunctionIdentity: "fixture.erb:1:@MAIN", FunctionOwner: "MAIN", NamePolicy: policy}, false},
		{"qualified local forged source target", RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: "ARG@OTHER:0 = 1", Fact: "$ARRAY:ARG:0", Target: "ARG@MAIN:0", Value: Constant(1), FunctionIdentity: "fixture.erb:1:@MAIN", FunctionOwner: "MAIN", NamePolicy: policy}, false},
		{"qualified local unbound identity", RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: "ARG@MAIN:0 = 1", Fact: "$ARRAY:ARG:0", Target: "ARG@MAIN:0", Value: Constant(1), FunctionIdentity: "fixture.erb:1:@OTHER", FunctionOwner: "MAIN", NamePolicy: policy}, false},
		{"setvar result", RuntimeFactWitness{Kind: RuntimeFactNamedResult, Source: `SETVAR("VALUE", 2)`, Fact: "RESULT", Target: "VALUE", Value: Constant(1), MutationKind: RuntimeMutationNamedSetVar, Declarations: declarations}, true},
		{"setvar target", RuntimeFactWitness{Kind: RuntimeFactNamedMutation, Source: `SETVAR("VALUE", 2)`, Fact: "VALUE", Target: "VALUE", Value: Constant(2), MutationKind: RuntimeMutationNamedSetVar, Declarations: declarations}, true},
		{"setvar system target", RuntimeFactWitness{Kind: RuntimeFactNamedMutation, Source: `SETVAR("FLAG:1", 2)`, Fact: "FLAG:1", Target: "FLAG:1", Value: Constant(2), MutationKind: RuntimeMutationNamedSetVar}, true},
		{"varsetex post-state unsupported", RuntimeFactWitness{Kind: RuntimeFactNamedMutation, Source: `VARSETEX("VALUE", 2)`, Fact: "VALUE", Target: "VALUE", Value: Constant(2), MutationKind: RuntimeMutationNamedVarSetEx, Declarations: declarations}, false},
		{"reset", RuntimeFactWitness{Kind: RuntimeFactCharacterReset, Source: "DELALLCHARA", Fact: "CHARANUM", Value: Constant(0)}, true},
		{"void character add", RuntimeFactWitness{Kind: RuntimeFactCharacterAdd, Source: "ADDVOIDCHARA", Command: "ADDVOIDCHARA", Fact: "CHARANUM", Previous: Constant(0), Value: Constant(1)}, true},
		{"forged void character command", RuntimeFactWitness{Kind: RuntimeFactCharacterAdd, Source: "DELALLCHARA", Command: "ADDVOIDCHARA", Fact: "CHARANUM", Previous: Constant(1), Value: Constant(0)}, false},
		{"character add", RuntimeFactWitness{Kind: RuntimeFactCharacterAdd, Source: "ADDCHARA 1", Command: "ADDCHARA", IDs: []int64{1}, Fact: "CHARANUM", Previous: Constant(0), Value: Constant(1), Catalog: catalog}, true},
		{"forged character add", RuntimeFactWitness{Kind: RuntimeFactCharacterAdd, Source: "ADDCHARA 1", Command: "ADDCHARA", IDs: []int64{1}, Fact: "CHARANUM", Previous: Constant(0), Value: Constant(2), Catalog: catalog}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := VerifyRuntimeFact(test.w); got != test.want {
				t.Fatalf("VerifyRuntimeFact() = %v, want %v", got, test.want)
			}
		})
	}
}
