package lineage

import "testing"

func TestWritableGlobalRankOneScalarAliasesOnlyZero(t *testing.T) {
	for _, test := range []struct {
		fact, target string
		policy       NamePolicy
		overlap      bool
	}{
		{"COUNT", "$ARRAY:COUNT:0", NamePolicy{}, true},
		{"COUNT", "$ARRAY:COUNT:1", NamePolicy{}, false},
		{"ABL", "$ARRAY:ABL:1", NamePolicy{}, true},
		{"USER_X", "$ARRAY:USER_X:1", NamePolicy{}, true},
		{"count", "$ARRAY:count:1", NamePolicy{Variables: NameMatchExact, Functions: NameMatchExact, Labels: NameMatchExact, Configured: true}, true},
	} {
		if got := runtimeFactMutationTargetsOverlap(test.fact, test.target, nil, test.policy); got != test.overlap {
			t.Errorf("%s / %s overlap = %t, want %t", test.fact, test.target, got, test.overlap)
		}
	}
}
