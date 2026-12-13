package engine

import (
	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	value "github.com/prepaser/eracheck/internal/proofkernel/value"

	source2 "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func TestSummaryCharacterCountPosts(t *testing.T) {
	catalog := source2.CharacterCatalog{
		Complete:     true,
		SPCharacters: source2.CharacterSPEnabled,
		Sources: []source2.CharacterCatalogSource{
			characterCatalogTestSource("normal.csv", "NO,1\nCFLAG,0,0\n", false),
		},
	}
	for _, test := range []struct {
		name      string
		function  SummaryFunction
		wantValue value.Value
		want      bool
	}{
		{
			name: "reset then literal transition",
			function: SummaryFunction{Name: "MAIN", Header: "@MAIN", CFG: graph.CFGCertificate{Nodes: []graph.Node{
				{Source: "DELALLCHARA"}, {Source: "ADDVOIDCHARA"}, {Source: "RETURN"},
			}}, ClaimCharacterCount: Constant(1)},
			wantValue: Constant(1), want: true,
		},
		{
			name: "catalog add",
			function: SummaryFunction{Name: "MAIN", Header: "@MAIN", CharacterCatalog: catalog, CFG: graph.CFGCertificate{Nodes: []graph.Node{
				{Source: "DELALLCHARA"}, {Source: "ADDCHARA 1"}, {Source: "RETURN"},
			}}, ClaimCharacterCount: Constant(1)},
			wantValue: Constant(1), want: true,
		},
		{
			name: "every normal return agrees",
			function: SummaryFunction{Name: "MAIN", Header: "@MAIN", CFG: graph.CFGCertificate{Nodes: []graph.Node{
				{Source: "IF FLAG"}, {Source: "DELALLCHARA"}, {Source: "RETURN"}, {Source: "ENDIF"},
				{Source: "DELALLCHARA"}, {Source: "RETURN"},
			}}, ClaimCharacterCount: Constant(0)},
			wantValue: Constant(0), want: true,
		},
		{
			name: "implicit path is unknown",
			function: SummaryFunction{Name: "MAIN", Header: "@MAIN", CFG: graph.CFGCertificate{Nodes: []graph.Node{
				{Source: "IF FLAG"}, {Source: "DELALLCHARA"}, {Source: "RETURN"}, {Source: "ENDIF"}, {Source: "RETURN"},
			}}, ClaimCharacterCount: Constant(0)},
			wantValue: Constant(0), want: false,
		},
		{
			name: "default add is summary barrier",
			function: SummaryFunction{Name: "MAIN", Header: "@MAIN", CFG: graph.CFGCertificate{Nodes: []graph.Node{
				{Source: "DELALLCHARA"}, {Source: "ADDDEFCHARA"}, {Source: "RETURN"},
			}}, ClaimCharacterCount: Constant(1)},
			wantValue: Constant(1), want: false,
		},
		{
			name: "dynamic add is summary barrier",
			function: SummaryFunction{Name: "MAIN", Header: "@MAIN", CFG: graph.CFGCertificate{Nodes: []graph.Node{
				{Source: "DELALLCHARA"}, {Source: "ADDCHARA ID"}, {Source: "RETURN"},
			}}, ClaimCharacterCount: Constant(1)},
			wantValue: Constant(1), want: false,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			verification := VerifySummaryClaims([]SummaryFunction{test.function}, nil)["MAIN"]
			got, ok := verification.CharacterCountPost.Value()
			if certified := verification.Fields&SummaryCharacterCountPost != 0; certified != test.want || ok != test.want || test.want && got != test.wantValue {
				t.Fatalf("character post = %#v, %v, fields=%#x; want %#v, %v", got, ok, verification.Fields, test.wantValue, test.want)
			}
		})
	}
}

func TestSummaryCharacterCountComposesOnlyCertifiedExactCalls(t *testing.T) {
	callee := SummaryFunction{
		Name: "RESET", Header: "@RESET", CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "DELALLCHARA"}, {Source: "RETURN"}}}, ClaimCharacterCount: Constant(0),
	}
	caller := SummaryFunction{
		Name: "MAIN", Header: "@MAIN", CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "CALL RESET"}, {Source: "ADDVOIDCHARA"}, {Source: "RETURN"}}},
		Calls: map[int][]SummaryCall{0: {{Target: "RESET"}}}, ClaimCharacterCount: Constant(1),
	}
	claims := VerifySummaryClaims([]SummaryFunction{callee, caller}, nil)
	if claims["RESET"].Fields&SummaryCharacterCountPost == 0 || claims["MAIN"].Fields&SummaryCharacterCountPost == 0 {
		t.Fatalf("exact call posts = %#x / %#x", claims["RESET"].Fields, claims["MAIN"].Fields)
	}
	for _, source := range []string{"TRYCALL RESET", "JUMP RESET", "CALLFORM RESET"} {
		t.Run(source, func(t *testing.T) {
			broken := caller
			broken.CFG = graph.CFGCertificate{Nodes: []graph.Node{{Source: source}, {Source: "RETURN"}}}
			broken.Calls = map[int][]SummaryCall{0: {{Target: "RESET", Optional: source[:3] == "TRY", Tail: source[:4] == "JUMP"}}}
			broken.ClaimCharacterCount = Constant(0)
			fields := VerifySummaryClaims([]SummaryFunction{callee, broken}, nil)["MAIN"].Fields
			if fields&SummaryCharacterCountPost != 0 {
				t.Fatalf("unsafe call certified %#x", fields)
			}
		})
	}
	broken := caller
	broken.Calls = nil
	if fields := VerifySummaryClaims([]SummaryFunction{callee, broken}, nil)["MAIN"].Fields; fields&SummaryCharacterCountPost != 0 {
		t.Fatalf("unclaimed call certified %#x", fields)
	}
}
