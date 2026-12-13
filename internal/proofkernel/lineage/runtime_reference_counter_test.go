package lineage

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func TestReferenceFactDoesNotSurviveAliasedLoopCounter(t *testing.T) {
	policy := NamePolicy{Configured: true, Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold}
	for _, body := range [][]string{
		{"REPEAT 1", "USER_A=0", "REND"},
		{"FOR COUNT,1,0", "NEXT"},
		{"FOR COUNT,0,1", "BREAK", "NEXT"},
	} {
		source := []string{"@MAIN", "CALL USER_F,COUNT", "RETURN", "@USER_F(USER_A)", "#DIM REF USER_A", "#DIM USER_Z", "USER_A=0"}
		source = append(source, body...)
		source = append(source, "USER_Z=1/USER_A", "RETURN")
		authority, _ := dynamicMethodAuthority(t, policy, source, nil)
		function, ok := engine.CurrentSourceFunction(authority, "USER_F")
		if !ok {
			t.Fatal("function source unavailable")
		}
		declarations := []MutationDeclaration{{Name: "USER_A", Source: "#DIM REF USER_A"}, {Name: "USER_Z", Source: "#DIM USER_Z"}}
		for index, node := range function.CFG.Nodes {
			if node.Source != "REPEAT 1" && node.Source != "REND" && node.Source != body[0] {
				continue
			}
			for _, tc := range []struct {
				fact      string
				preserved bool
			}{
				{"USER_A", false}, {"$ARRAY:USER_A:0", false}, {"$ARRAY:USER_A:1", true}, {"COUNT", false}, {"USER_Z", true},
			} {
				witness := RuntimeStatementPreservationWitness{Source: node.Source, SourceNode: index, FunctionOwner: "USER_F", Fact: tc.fact,
					NamePolicy: policy, SyntaxPolicy: function.CFG.SyntaxPolicy, Declarations: declarations}
				if got := VerifyRuntimeStatementPreservationWithCFG(witness, function.CFG).Certified; got != tc.preserved {
					t.Errorf("%q fact %q: preserved=%t, want %t", node.Source, tc.fact, got, tc.preserved)
				}
			}
		}
		for index, node := range function.CFG.Nodes {
			if node.Source != "BREAK" {
				continue
			}
			verifier := runtimeFactLineageVerifier{nodes: function.CFG.Nodes, fact: "USER_A", authority: authority,
				functionIdentity: function.CFG.FunctionIdentity, policy: policy, syntax: function.CFG.SyntaxPolicy}
			if verifier.breakPreservesFact(index, nil) {
				t.Error("BREAK preserved a possible counter alias")
			}
		}
	}
}
