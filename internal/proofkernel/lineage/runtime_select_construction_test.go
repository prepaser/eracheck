package lineage

import (
	"testing"

	engine "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func TestRuntimeSelectConstructionUsesSourceAuthority(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	for _, tc := range []struct {
		name, clause string
		unsafe       bool
	}{
		{"literal prefix", "CASE 1, ++USER_X", false},
		{"constructor effect", `CASE 1, GETNUM(ITEMPRICE,"KEY",++USER_X)`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lines := []string{"@MAIN", "#DIM USER_X", "USER_X=0", "SELECTCASE 1", tc.clause, "ENDSELECT", "PRINTV 1/USER_X", "RETURN"}
			authority, _ := dynamicMethodAuthority(t, policy, lines, nil)
			function, ok := engine.CurrentSourceFunction(authority, "MAIN")
			if !ok {
				t.Fatal("missing source function")
			}
			at := -1
			for i, node := range function.CFG.Nodes {
				if node.Source == "SELECTCASE 1" {
					at = i
					break
				}
			}
			if at < 0 {
				t.Fatal("missing select")
			}
			v := runtimeFactLineageVerifier{nodes: function.CFG.Nodes, functionIdentity: function.CFG.FunctionIdentity, policy: policy, authority: authority}
			transition := RuntimeFactTransition{PreserveStatement: &RuntimeStatementPreservationWitness{FunctionOwner: "MAIN"}}
			if got := v.selectConstructionMayMutate(at, transition); got != tc.unsafe {
				t.Fatalf("construction risk = %v, want %v", got, tc.unsafe)
			}
			transition.PreserveStatement.FunctionOwner = "OTHER"
			if !v.selectConstructionMayMutate(at, transition) {
				t.Fatal("accepted forged owner")
			}
		})
	}
}
