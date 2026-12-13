package mutation

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestQualifiedLocalCanonicalTargetUsesFunctionPolicy(t *testing.T) {
	names := policy.NamePolicy{Variables: policy.NameMatchExact, Functions: policy.NameMatchFold, Labels: policy.NameMatchExact, Configured: true}
	for _, test := range []struct{ source, want string }{
		{"LOCAL@other", "LOCAL@OTHER"},
		{"LOCAL@other:0", "LOCAL@OTHER:0"},
		{"local@other:1", "local@OTHER:1"},
		{"USER_N@other:0", "USER_N@other:0"},
	} {
		got, ok := CanonicalTargetWithPolicy(test.source, names)
		if !ok || got != test.want {
			t.Errorf("CanonicalTargetWithPolicy(%q) = %q, %t, want %q", test.source, got, ok, test.want)
		}
	}
	target, ok := NormalizeMutationTargetWithPolicy(MutationTarget{Kind: MutationGlobalElement, Name: "LOCAL@other", Suffix: ":0"}, names)
	if !ok || target.Name != "LOCAL@OTHER" || target.Suffix != ":0" {
		t.Fatalf("normalized effect target = %+v, %t", target, ok)
	}
}
