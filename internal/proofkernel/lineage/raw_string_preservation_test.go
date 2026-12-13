package lineage

import "testing"

func TestRawStringAssignmentPreservationAuthenticatesEvaluatedFragments(t *testing.T) {
	declarations := []MutationDeclaration{
		{Name: "USER_X", Source: "#DIM USER_X"},
		{Name: "USER_S", Source: "#DIMS USER_S,3"},
		{Name: "USER_REF", Source: "#DIMS REF USER_REF,0"},
	}
	for _, test := range []struct {
		source, fact string
		want         bool
	}{
		{`USER_S = TOSTR(++USER_X)`, "USER_X", true},
		{`USER_S = {++USER_X}`, "USER_X", false},
		{`USER_S:++USER_X = text`, "USER_X", false},
		{`USER_S = {USER_CHANGE()}`, "USER_X", false},
		{`USER_S '= TOSTR(++USER_X)`, "USER_X", false},
		{`USER_REF = text`, "RESULTS", false},
		{`USER_S = text`, "USER_REF", false},
		{`USER_S = text`, "RESULTS", true},
		{`UNKNOWN = text`, "USER_X", false},
	} {
		t.Run(test.source+"/"+test.fact, func(t *testing.T) {
			result := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{
				Source: test.source, Fact: test.fact, Declarations: declarations,
			})
			if result.Certified != test.want {
				t.Fatalf("certified=%v, want %v: %+v", result.Certified, test.want, result)
			}
		})
	}
}
