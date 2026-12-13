package lineage

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func TestSkippedFormattedIncrementPreservation(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	source := `USER_R=0 && STRLENS(@"{USER_N++}")`
	authority, _ := dynamicMethodAuthority(t, policy, []string{"@MAIN", "#DIM USER_N", "#DIM USER_R", source, "RETURN"}, nil)
	shadow, ok := authority.IssueFunctionShadowAuthority()
	if !ok {
		t.Fatal("missing shadow authority")
	}
	function, ok := engine.CurrentSourceFunction(authority, "MAIN")
	if !ok {
		t.Fatal("missing function")
	}
	w := RuntimeStatementPreservationWitness{Source: source, Fact: "USER_N", FunctionOwner: "MAIN", NamePolicy: policy, Profile: EngineEmueraEM,
		Authority: authority, FunctionShadowAuthority: &shadow, profileBound: true, functionIdentity: function.CFG.FunctionIdentity,
		Declarations: []MutationDeclaration{{Name: "USER_N", Source: "#DIM USER_N"}, {Name: "USER_R", Source: "#DIM USER_R"}}}
	left, right, operator, _ := summarySourceAssignmentParts(source)
	if !runtimeSkippedFormattedIncrementPreserves(w, "USER_N", left, right, operator) {
		t.Fatal("safe skipped increment rejected")
	}
	for _, invalid := range []string{`1 && STRLENS(@"{USER_N++}")`, `0 && STRLENS(@"{GETNUM(USER_N++)}")`, `0 && STRLENS(@"{USER_N++}{OTHER++}")`} {
		if runtimeSkippedFormattedIncrementPreserves(w, "USER_N", left, invalid, operator) {
			t.Fatalf("unsafe expression accepted: %s", invalid)
		}
	}
	w.FunctionShadowAuthority = nil
	if runtimeSkippedFormattedIncrementPreserves(w, "USER_N", left, right, operator) {
		t.Fatal("missing shadow authority accepted")
	}
}
