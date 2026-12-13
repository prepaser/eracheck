package lineage

import "testing"

func TestRuntimeLineageBindsDirectCallTokenProfile(t *testing.T) {
	for _, test := range []struct {
		outer, token EngineProfile
		want         bool
	}{
		{EngineCommon, EngineCommon, true},
		{EngineEmueraEM, EngineEmueraEM, true},
		{EngineCommon, EngineEmueraEM, false},
		{EngineEmueraEM, EngineCommon, false},
	} {
		token := profileTestToken(t, test.token)
		witness := RuntimeFactLineageWitness{
			CFG: CFGCertificate{Profile: test.outer, Nodes: []Node{
				{Source: "VALUE = 0"}, {Source: "CALL SAFE"}, {Source: "PRINTL after"},
			}},
			Node: 2, Fact: "VALUE", Value: Constant(0),
			Transitions: []RuntimeFactTransition{
				{Node: 0, Witness: RuntimeFactWitness{
					Kind: RuntimeFactDirectAssignment, Source: "VALUE = 0", Fact: "VALUE", Target: "VALUE", Value: Constant(0),
					Declarations: []MutationDeclaration{{Name: "VALUE", Source: "#DIM GLOBAL VALUE"}},
				}},
				{Node: 1, PreserveCall: &RuntimeFactCallPreserveWitness{
					Site: CallSiteWitness{Source: "CALL SAFE", Command: "CALL", Target: "SAFE", Profile: test.outer},
					Fact: "VALUE", Token: token, Revision: token.SourceRevision(),
				}},
			},
		}
		if got := VerifyRuntimeFactLineage(witness); got != test.want {
			t.Fatalf("outer=%v token=%v verified=%t, want %t", test.outer, test.token, got, test.want)
		}
	}
}
