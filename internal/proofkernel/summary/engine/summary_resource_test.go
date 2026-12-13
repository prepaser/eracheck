package engine

import (
	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	"testing"

	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"
)

const testSummaryMapItemsState = "$STATE:MAP:items"

func TestSummaryResourcePosts(t *testing.T) {
	for _, test := range []struct {
		name, source, key string
		value             value2.Value
		want              bool
	}{
		{"map create", `USER_N = MAP_CREATE("items")`, testSummaryMapItemsState, Constant(1), true},
		{"xml release", `USER_N = XML_RELEASE(7)`, "$STATE:XML:7", Constant(0), true},
		{"graphics create", `USER_N = GCREATE(3, 1, 1)`, "$STATE:GRAPHICS:3", Constant(1), true},
		{"conditional sprite create", `SPRITECREATE("asset", 0)`, "$STATE:SPRITE:ASSET", Constant(1), false},
		{"dynamic key", `MAP_CREATE(NAME)`, testSummaryMapItemsState, Constant(1), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			function := SummaryFunction{
				Name: "MAIN", Header: "@MAIN",
				Profile:        value2.EngineEmueraEM,
				Declarations:   []string{"#DIM USER_N"},
				CFG:            graph.CFGCertificate{Nodes: []graph.Node{{Source: test.source}, {Source: "RETURN"}}, Profile: value2.EngineEmueraEM},
				ClaimResources: map[string]value2.Value{test.key: test.value},
			}
			verification := VerifySummaryClaims([]SummaryFunction{function}, nil)["MAIN"]
			if got := verification.Resources[test.key]; got != test.want || (verification.Fields&SummaryResourcePost != 0) != test.want {
				t.Fatalf("resource post = %#v, fields=%#x, want %v", verification.Resources, verification.Fields, test.want)
			}
		})
	}
}

func TestSummarySpriteReleaseClearsAnimatedSubtype(t *testing.T) {
	const anime = "$STATE:SPRITEANIME:ASSET"
	for _, configured := range []bool{false, true} {
		policy := policy2.NamePolicy{Variables: policy2.NameMatchFold, Functions: policy2.NameMatchFold, Labels: policy2.NameMatchFold, OrdinalIgnoreCase: true, Configured: configured}
		syntax := policy2.SyntaxPolicy{Configured: configured}
		for _, release := range []string{`SPRITEDISPOSE "asset"`, `SPRITEDISPOSE("asset")`} {
			for _, claimed := range []int{0, 1} {
				function := SummaryFunction{
					Name: "MAKE", Header: "@MAKE", Profile: value2.EngineEmueraEM, NamePolicy: policy, SyntaxPolicy: syntax,
					CFG: graph.CFGCertificate{Profile: value2.EngineEmueraEM, NamePolicy: policy, SyntaxPolicy: syntax, Nodes: []graph.Node{
						{Source: `SPRITEANIMECREATE "asset", 1, 1`}, {Source: release}, {Source: "RETURN"},
					}},
					ClaimResources: map[string]value2.Value{anime: Constant(claimed)},
				}
				verification := VerifySummaryClaims([]SummaryFunction{function}, nil)["MAKE"]
				want := claimed == 0
				if verification.Resources[anime] != want || (verification.Fields&SummaryResourcePost != 0) != want {
					t.Fatalf("configured=%v release=%q claimed=%d: resources=%v fields=%#x", configured, release, claimed, verification.Resources, verification.Fields)
				}
				for _, token := range verification.PostTokens {
					if token.CertifiesResource("MAKE", anime, Constant(1)) {
						t.Fatal("disposed animated sprite received an existence token")
					}
				}
			}
		}
	}
}

func TestSummaryResourcePostJoinsAndCalls(t *testing.T) {
	callee := SummaryFunction{
		Name: "MAKE", Header: "@MAKE", Profile: value2.EngineEmueraEM, Declarations: []string{"#DIM USER_N"},
		CFG:            graph.CFGCertificate{Nodes: []graph.Node{{Source: `USER_N = MAP_CREATE("items")`}, {Source: "RETURN"}}, Profile: value2.EngineEmueraEM},
		ClaimResources: map[string]value2.Value{testSummaryMapItemsState: Constant(1)},
	}
	caller := SummaryFunction{
		Name: "MAIN", Header: "@MAIN", Profile: value2.EngineEmueraEM,
		CFG:            graph.CFGCertificate{Nodes: []graph.Node{{Source: "CALL MAKE"}, {Source: "RETURN"}}, Profile: value2.EngineEmueraEM},
		Calls:          map[int][]SummaryCall{0: {{Target: "MAKE"}}},
		ClaimResources: map[string]value2.Value{testSummaryMapItemsState: Constant(1)},
	}
	claims := VerifySummaryClaims([]SummaryFunction{callee, caller}, nil)
	if !claims["MAKE"].Resources[testSummaryMapItemsState] || !claims["MAIN"].Resources[testSummaryMapItemsState] {
		t.Fatalf("exact call resource claims = %#v", claims)
	}
	for _, token := range claims["MAKE"].PostTokens {
		if token.CertifiesResource("MAKE", "$STATE:MAP:other", Constant(1)) {
			t.Fatal("resource post token accepted another literal key")
		}
	}
	mixed := SummaryFunction{
		Name: "MIXED", Header: "@MIXED", Profile: value2.EngineEmueraEM,
		CFG: graph.CFGCertificate{Profile: value2.EngineEmueraEM, Nodes: []graph.Node{
			{Source: "IF FLAG"}, {Source: `MAP_CREATE("items")`}, {Source: "RETURN"}, {Source: "ENDIF"}, {Source: "RETURN"},
		}},
		ClaimResources: map[string]value2.Value{testSummaryMapItemsState: Constant(1)},
	}
	if fields := VerifySummaryClaims([]SummaryFunction{mixed}, nil)["MIXED"].Fields; fields&SummaryResourcePost != 0 {
		t.Fatalf("partial resource post certified %#x", fields)
	}
}
