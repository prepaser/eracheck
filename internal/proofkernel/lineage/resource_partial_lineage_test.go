package lineage

import "testing"

func TestResourceLineageRejectsOnlyRequiredUnknownTransitions(t *testing.T) {
	const creation = `MAP_CREATE("items")`
	for _, test := range []struct {
		name  string
		nodes []Node
		at    int
		want  bool
	}{
		{"unknown successor", []Node{{Source: creation}, {Source: "PRINTL observation"}, {Source: "CALL UNKNOWN"}}, 1, true},
		{"unknown predecessor", []Node{{Source: creation}, {Source: "CALL UNKNOWN"}, {Source: "PRINTL observation"}}, 2, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			witness := ResourceFactLineageWitness{
				CFG: CFGCertificate{Nodes: test.nodes}, Node: test.at,
				Fact: "$STATE:MAP:items", Value: Constant(1),
				Transitions: []ResourceFactTransition{{Node: 0, Witness: ResourceStateWitness{
					Source: creation, Family: "map", Key: "items", Value: Constant(1),
				}}},
			}
			if got := verifyTestResourceFactLineage(witness); got != test.want {
				t.Fatalf("verified=%v, want %v", got, test.want)
			}
		})
	}
}
