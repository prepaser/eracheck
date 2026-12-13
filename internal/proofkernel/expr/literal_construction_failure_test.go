package expr

import "testing"

func TestLegacyGetbitParseFailureIsBoundToSourceRoot(t *testing.T) {
	b := newLegacyLoadReductionBuilder()
	root := b.integer(1)
	bad := b.call("GETBIT", b.integer(1), b.integer(64))
	certificate := b.certificate(root)
	certificate.Profile = EngineEmuera1824
	certificate.Source = "1"
	if HasLegacyGetbitParseFailure(certificate) {
		t.Fatal("an unrelated certificate node changed source admission")
	}
	certificate.Root = bad
	certificate.Source = "GETBIT(1,64)"
	if !HasLegacyGetbitParseFailure(certificate) {
		t.Fatal("the source-bound invalid GETBIT was not detected")
	}
}
