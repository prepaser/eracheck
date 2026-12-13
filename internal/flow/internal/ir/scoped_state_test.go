package ir

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestScopedVariableNameKeepsUnconfiguredFallback(t *testing.T) {
	names := policy.NamePolicy{Variables: policy.NameMatchFold, Functions: policy.NameMatchFold, CultureSensitive: true}
	if got := ScopedVariableNameWithOwner(names, "LOCAL@other_i", "MAIN"); got != "LOCAL@OTHER_I" {
		t.Fatalf("scoped name = %q", got)
	}
	if got := ScopedVariableNameWithOwner(names, "USER_i", "MAIN"); got != "USER_I" {
		t.Fatalf("variable name = %q", got)
	}
	names.Configured = true
	if got := ScopedVariableNameWithOwner(names, "LOCAL@other_i", "MAIN"); got != "" {
		t.Fatalf("ambiguous configured name = %q", got)
	}
}
