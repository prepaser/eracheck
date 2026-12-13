package policy

import "testing"

func TestNamePolicyNormalization(t *testing.T) {
	policy := DefaultNamePolicy()
	if got, ok := policy.Normalize(NameVariables, "\u3000foo\t"); !ok || got != "FOO" {
		t.Fatalf("default normalization: %q %v", got, ok)
	}
	exact := NamePolicy{Variables: NameMatchExact, Functions: NameMatchExact, Labels: NameMatchExact, Configured: true}
	if got, ok := exact.NormalizeLiteral(NameVariables, "foo"); !ok || got != "foo" {
		t.Fatalf("exact normalization: %q %v", got, ok)
	}
}

func TestNamePolicyRevision(t *testing.T) {
	if DefaultNamePolicy().Revision() == "" {
		t.Fatal("default name policy has no revision")
	}
	changed := DefaultNamePolicy()
	changed.Functions = NameMatchExact
	if changed.Revision() == DefaultNamePolicy().Revision() {
		t.Fatal("function name policy change did not change revision")
	}
}

func TestSyntaxPolicyDefaultsAndRevision(t *testing.T) {
	policy := DefaultSyntaxPolicy()
	if !policy.Effective().AllowFullWidthSpace || policy.Revision() == "" {
		t.Fatalf("default syntax policy: %#v", policy)
	}
	if SyntaxSpaceRevision := SyntaxPolicyRevision(false, false, false, SourceMarkersNone, false); SyntaxSpaceRevision != KnownSyntaxPolicyRevisionDeny {
		t.Fatalf("known syntax revision: %s", SyntaxSpaceRevision)
	}
}

func TestSyntaxPolicyRevisionBindsSourceMarkerContext(t *testing.T) {
	base := SyntaxPolicy{Configured: true}
	modern := base
	modern.Markers = SourceMarkersModern
	legacy := base
	legacy.Markers = SourceMarkersLegacy
	debug := modern
	debug.Debug = true
	if base.Revision() == modern.Revision() || modern.Revision() == legacy.Revision() || modern.Revision() == debug.Revision() {
		t.Fatalf("marker policy revisions are not distinct: base=%q modern=%q legacy=%q debug=%q", base.Revision(), modern.Revision(), legacy.Revision(), debug.Revision())
	}
}
