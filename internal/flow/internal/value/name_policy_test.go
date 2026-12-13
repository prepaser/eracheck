package value

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestStateFactNameWithOwnerUsesSeparateNamePolicies(t *testing.T) {
	names := policy.NamePolicy{Variables: policy.NameMatchFold, Functions: policy.NameMatchExact, Configured: true}
	for _, test := range []struct {
		fact, owner, want string
	}{
		{"LOCAL@Main", "Main", "LOCAL"},
		{"LOCAL@main", "Main", "LOCAL@main"},
		{"$ARRAY:local@Main:0:2", "Main", "$ARRAY:LOCAL:0:2"},
		{"$ARRAY:local@main:0:2", "Main", "$ARRAY:LOCAL@main:0:2"},
		{"$RESOURCE:map:key", "Main", "$RESOURCE:map:key"},
	} {
		if got := StateFactNameWithOwner(names, test.fact, test.owner); got != test.want {
			t.Errorf("StateFactNameWithOwner(%q, %q) = %q, want %q", test.fact, test.owner, got, test.want)
		}
	}
}
