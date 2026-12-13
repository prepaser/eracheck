package engine

import (
	"testing"

	policy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	value "github.com/prepaser/eracheck/internal/proofkernel/value"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func TestSummaryPostTokensBindVerifiedFunctionTargets(t *testing.T) {
	function := SummaryFunction{
		Name: "SET", Header: "@SET(ARG)", Parameters: []string{"ARG"},
		RefParameters: []bool{true}, Declarations: []string{summaryRefArg},
		GlobalDeclarations: []proofsource.GlobalDeclaration{
			testSummaryDeclaration("globals.erh:1", "#DIM GLOBAL VALUE"),
		},
		CFG: graph.CFGCertificate{Nodes: []graph.Node{
			{Source: "ARG = 3"}, {Source: "VALUE = 3"}, {Source: "DELALLCHARA"}, {Source: "RETURN"},
		}},
		ClaimMayReturn:      true,
		ClaimRefValues:      map[int]value.Value{0: Constant(3)},
		ClaimGlobalValues:   map[string]value.Value{"VALUE": Constant(3)},
		CharacterCatalog:    proofsource.CharacterCatalog{Complete: true},
		ClaimCharacterCount: Constant(0),
	}
	verification := VerifySummaryClaims([]SummaryFunction{function}, nil)["SET"]
	var ref, global, character bool
	for _, token := range verification.PostTokens {
		ref = ref || token.CertifiesRef("SET", 0, Constant(3))
		global = global || token.CertifiesGlobal("SET", "VALUE", Constant(3))
		character = character || token.CertifiesCharacterCount("SET", Constant(0))
		if token.CertifiesGlobal("OTHER", "VALUE", Constant(3)) ||
			token.CertifiesGlobal("SET", "OTHER", Constant(3)) ||
			token.CertifiesGlobal("SET", "VALUE", Constant(4)) {
			t.Fatal("post token accepted a forged binding")
		}
	}
	if !ref || !global || !character {
		t.Fatalf("issued post tokens = %#v", verification.PostTokens)
	}
	var globalToken SummaryPostToken
	for _, token := range verification.PostTokens {
		if token.CertifiesGlobal("SET", "VALUE", Constant(3)) {
			globalToken = token
			break
		}
	}
	exact := globalToken
	exact.policy = policy.DefaultNamePolicy()
	exact.policy.Variables = policy.NameMatchExact
	exact.name = "Mixed"
	exact.seal = summaryPostTokenSeal(exact)
	tampered := globalToken
	tampered.name = "TAMPERED"
	tokens := append(append([]SummaryPostToken(nil), verification.PostTokens...), exact, tampered, SummaryPostToken{})
	posts := map[string]value.Value{
		"VALUE": Constant(3), "value": Constant(3), "Mixed": Constant(3), "mixed": Constant(3),
		"TAMPERED": Constant(3), "OTHER": Constant(3),
	}
	for _, name := range []string{"SET", "OTHER"} {
		got := CertifiedGlobalPosts(tokens, name, posts)
		for target, wantValue := range posts {
			want := false
			for _, token := range tokens {
				want = want || token.CertifiesGlobal(name, target, wantValue)
			}
			if got[target] != want {
				t.Fatalf("batch certification for %s/%s = %v, want %v", name, target, got[target], want)
			}
		}
	}
	batched := CertifiedGlobalPosts(tokens, "SET", posts)
	if !batched["VALUE"] || !batched["value"] || !batched["Mixed"] || batched["mixed"] || batched["TAMPERED"] {
		t.Fatalf("batch accepted incorrect names or a tampered token: %#v", batched)
	}
	if len(CertifiedGlobalPosts(tokens, "SET", map[string]value.Value{"VALUE": Constant(4)})) != 0 {
		t.Fatal("batch certification accepted an incorrect value")
	}
	resource := globalToken
	resource.kind, resource.name, resource.value = summaryPostResource, "$STATE:MAP:items", Constant(1)
	resource.seal = summaryPostTokenSeal(resource)
	refElement := globalToken
	refElement.kind, refElement.name, refElement.parameter, refElement.suffix = summaryPostRefElement, "", 2, ":1"
	refElement.seal = summaryPostTokenSeal(refElement)
	indexedVerification := verification
	indexedVerification.PostTokens = append(tokens, resource, refElement)
	index := indexedVerification.PostIndex("SET")
	if !index.Global("VALUE", Constant(3)) || !index.Ref(0, Constant(3)) || !index.RefElement(2, ":1", Constant(3)) || !index.Resource("$STATE:MAP:items", Constant(1)) || !index.CharacterCount(Constant(0)) {
		t.Fatal("index rejected valid post tokens")
	}
	if index.Resource("$STATE:MAP:ITEMS", Constant(1)) || index.RefElement(2, ":2", Constant(3)) || index.RefElement(1, ":1", Constant(3)) || index.Global("TAMPERED", Constant(3)) || index.Ref(0, Constant(4)) {
		t.Fatal("index accepted an altered target, value, or token")
	}
	if indexedVerification.PostIndex("OTHER").Resource("$STATE:MAP:items", Constant(1)) {
		t.Fatal("index accepted a post from another function")
	}
	function.CFG.Nodes[0].Source = "ARG = 2"
	function.ClaimRefValues[0] = Constant(2)
	verification = VerifySummaryClaims([]SummaryFunction{function}, nil)["SET"]
	if verification.RefValues[0] || !verification.Globals["VALUE"] {
		t.Fatal("a conflicting global write retained the possibly aliased REF post-state")
	}
}

func TestSummaryIntrinsicRefWriteInvalidatesAliasedGlobalFacts(t *testing.T) {
	function := SummaryFunction{
		Name: "SET", Header: "@SET(A)", Parameters: []string{"A"}, RefParameters: []bool{true},
		Declarations: []string{"#DIM REF A, 0"},
		GlobalDeclarations: []proofsource.GlobalDeclaration{
			testSummaryDeclaration("globals.erh:1", "#DIM G, 1"),
		},
		CFG: graph.CFGCertificate{Nodes: []graph.Node{
			{Source: "G:0 = 1"}, {Source: "INC A:0"}, {Source: "RETURN"},
		}},
		ClaimMayReturn: true, ClaimGlobalValues: map[string]value.Value{"$ARRAY:G:0": Constant(1)},
	}
	verification := VerifySummaryClaims([]SummaryFunction{function}, nil)["SET"]
	if verification.Globals["$ARRAY:G:0"] {
		t.Fatal("intrinsic REF write retained a possibly aliased global fact")
	}
}

func TestTargetPostRequiresUnchangedAliasedStorage(t *testing.T) {
	function := SummaryFunction{
		Name: "SET", Header: "@SET(A)", Parameters: []string{"A"}, RefParameters: []bool{true},
		Declarations:   []string{"#DIM REF A, 0"},
		CFG:            graph.CFGCertificate{Nodes: []graph.Node{{Source: "TARGET:0 = 0"}, {Source: "RETURN"}}},
		ClaimMayReturn: true, ClaimGlobalValues: map[string]value.Value{"$ARRAY:TARGET:0": Constant(0)},
	}
	verified := VerifySummaryClaims([]SummaryFunction{function}, nil)["SET"]
	if !verified.Globals["$ARRAY:TARGET:0"] {
		t.Fatalf("constant TARGET post was not certified: %#v", verified.Globals)
	}
	function.CFG.Nodes = []graph.Node{{Source: "TARGET:0 = 0"}, {Source: "A:0 = 1"}, {Source: "RETURN"}}
	verified = VerifySummaryClaims([]SummaryFunction{function}, nil)["SET"]
	if verified.Globals["$ARRAY:TARGET:0"] {
		t.Fatal("possibly aliased REF write retained a TARGET post")
	}
	function.CFG.Nodes = []graph.Node{{Source: "TARGET:0 = 0"}, {Source: "TARGET = 1"}, {Source: "RETURN"}}
	verified = VerifySummaryClaims([]SummaryFunction{function}, nil)["SET"]
	if verified.Globals["$ARRAY:TARGET:0"] {
		t.Fatal("bare TARGET write retained the old element-zero post")
	}
}
