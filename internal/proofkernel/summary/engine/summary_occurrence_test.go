package engine

import (
	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	mutation "github.com/prepaser/eracheck/internal/proofkernel/mutation"
)

func TestSummaryMutationKeepsOnlyExecutableActuals(t *testing.T) {
	for _, expression := range []string{"0 && SET(A) || SET(B)", "SET(B) || (0 && SET(A))"} {
		functions := []SummaryFunction{
			{
				Name: "SET", Header: "@SET(ARG)", ReturnDirective: "#FUNCTION",
				Declarations: []string{"#DIM REF ARG"}, Parameters: []string{"ARG"}, RefParameters: []bool{true},
				CFG:            graph.CFGCertificate{Nodes: []graph.Node{{Source: "#FUNCTION"}, {Source: "ARG = 7"}, {Source: "RETURNF 1"}}},
				ClaimMayReturn: true, ClaimMutations: []mutation.MutationTarget{{Kind: mutation.MutationRefWhole, Parameter: 0}},
			},
			{
				Name: "WRAP", Header: "@WRAP(A, B)",
				Declarations: []string{"#DIM REF A", "#DIM REF B"}, Parameters: []string{"A", "B"}, RefParameters: []bool{true, true},
				CFG:            graph.CFGCertificate{Nodes: []graph.Node{{Source: "IF " + expression}, {Source: "RETURN"}, {Source: "ENDIF"}, {Source: "RETURN"}}},
				Calls:          map[int][]SummaryCall{0: {{Target: "SET"}}},
				ClaimMayReturn: true, ClaimMutations: []mutation.MutationTarget{{Kind: mutation.MutationRefWhole, Parameter: 1}},
			},
		}
		verified := VerifySummaryClaims(functions, nil)["WRAP"]
		if verified.Fields&SummaryMutationFootprint == 0 || !mutation.SameMutationTargets(verified.Mutations, functions[1].ClaimMutations) {
			t.Fatalf("%s: actual-specific footprint not independently certified: %+v", expression, verified)
		}
		functions[1].ClaimMutations = []mutation.MutationTarget{{Kind: mutation.MutationRefWhole, Parameter: 0}}
		if wrong := VerifySummaryClaims(functions, nil)["WRAP"]; wrong.Fields&SummaryMutationFootprint != 0 {
			t.Fatalf("%s: wrong actual mutation certified", expression)
		}
	}
}
