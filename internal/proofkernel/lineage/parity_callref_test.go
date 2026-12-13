package lineage

import "testing"

func TestCallRefFactResolvesQualifiedCurrentOwner(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchExact, Labels: NameMatchExact, Configured: true}
	actuals := []CallSiteActual{{Kind: CallSiteActualName, Name: "ARG@MAIN"}}
	if got := callRefFactWithOwner(actuals, "MAIN", 0, policy); got != "ARG" {
		t.Fatalf("qualified current-owner fact = %q", got)
	}
	if got := callRefFactWithOwner(actuals, "OTHER", 0, policy); got != "ARG@MAIN" {
		t.Fatalf("qualified remote-owner fact = %q", got)
	}
}
