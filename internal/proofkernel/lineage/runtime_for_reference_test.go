package lineage

import "testing"

func TestForReferencePreservation(t *testing.T) {
	declarations := []MutationDeclaration{{Name: "REFVAR", Source: "#DIM REF REFVAR,0"}}
	for _, test := range []struct {
		source, fact string
		preserved    bool
	}{
		{"FOR REFVAR:1,0,2", "$ARRAY:VALUES:1", false},
		{"FOR REFVAR:0,0,2", "$ARRAY:VALUES:1", true},
		{"FOR REFVAR:0,0,2", "COUNT", false},
		{"FOR REFVAR:INDEX,0,2", "$ARRAY:VALUES:1", false},
	} {
		w := RuntimeStatementPreservationWitness{Source: test.source, Fact: test.fact, Declarations: declarations}
		if got := VerifyRuntimeStatementPreservation(w).Certified; got != test.preserved {
			t.Errorf("%s preserving %s = %t, want %t", test.source, test.fact, got, test.preserved)
		}
	}
}
