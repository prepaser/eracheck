package lineage

import (
	"testing"

	mutation "github.com/prepaser/eracheck/internal/proofkernel/mutation"
)

func TestMutationCanonicalizationKeepsNamePolicy(t *testing.T) {
	policies := []struct {
		name   string
		policy NamePolicy
		other  string
	}{
		{
			name:   "exact",
			policy: NamePolicy{Variables: NameMatchExact, Functions: NameMatchExact, Labels: NameMatchExact, Configured: true},
			other:  "VALUE",
		},
		{
			name:   "ordinal",
			policy: NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, OrdinalIgnoreCase: true, Configured: true},
			other:  "XS",
		},
	}
	for _, test := range policies {
		t.Run(test.name, func(t *testing.T) {
			name := "value"
			if test.name == "ordinal" {
				name = "Xſ"
			}
			got := mutation.CanonicalMutationTargetsWithPolicy([]MutationTarget{{Kind: MutationGlobalWhole, Name: name}}, test.policy)
			if len(got) != 1 || got[0].Name != name {
				t.Fatalf("canonical mutation = %#v, want %q", got, name)
			}
			if !summaryPreservationMutationOverlap(got, nil, name, test.policy) {
				t.Fatalf("same policy name did not overlap: %#v", got)
			}
			if summaryPreservationMutationOverlap(got, nil, test.other, test.policy) {
				t.Fatalf("distinct policy name overlapped: %#v", got)
			}
		})
	}
}
