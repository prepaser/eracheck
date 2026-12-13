package lineage

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func TestCaseSkippedIncrementPreservation(t *testing.T) {
	policy := NamePolicy{Configured: true, Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold}
	for _, tc := range []struct {
		name, selection, clause string
		preserved               bool
	}{
		{"matched", "0", "CASE 0, USER_X++", true},
		{"not matched", "1", "CASE 0, USER_X++", false},
		{"unknown selection", "USER_Y", "CASE 0, USER_X++", false},
		{"unsafe construction", "0", "CASE 0, USER_F(USER_X++)", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lines := []string{"@MAIN", "#DIM USER_X", "#DIM USER_Y", "SELECTCASE " + tc.selection, tc.clause, "PRINTL hit", "ENDSELECT", "RETURN"}
			authority, _ := dynamicMethodAuthority(t, policy, lines, nil)
			function, ok := engine.CurrentSourceFunction(authority, "MAIN")
			if !ok {
				t.Fatal("missing function")
			}
			for at, node := range function.CFG.Nodes {
				if node.Source != tc.clause {
					continue
				}
				w := RuntimeStatementPreservationWitness{Source: tc.clause, SourceNode: at, FunctionOwner: "MAIN", Fact: "USER_X", NamePolicy: policy, SyntaxPolicy: function.SyntaxPolicy, Declarations: []MutationDeclaration{{Name: "USER_X", Source: "#DIM USER_X"}}}
				if got := VerifyRuntimeStatementPreservationWithCFG(w, function.CFG).Certified; got != tc.preserved {
					t.Fatalf("preserved = %v, want %v", got, tc.preserved)
				}
				return
			}
			t.Fatal("missing case")
		})
	}
}
