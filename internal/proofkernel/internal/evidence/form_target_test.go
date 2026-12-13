package evidence

import "testing"

func TestFormTargetProofBindsSourceAndRuntimeContext(t *testing.T) {
	proof, ok := IssueFormTargetProof(FormTargetProofInput{
		Source: "MAIN", Target: "TARGET", Namespace: 1, Profile: 2,
		SourceSHA256: "0000000000000000000000000000000000000000000000000000000000000000",
		Node:         3, Fingerprint: "fingerprint",
	})
	if !ok || !proof.Valid() {
		t.Fatal("valid FORM proof was rejected")
	}
	if !proof.Matches("MAIN", "TARGET", 1, 2) {
		t.Fatal("matching FORM context was rejected")
	}
	if proof.Matches("OTHER", "TARGET", 1, 2) || proof.Matches("MAIN", "OTHER", 1, 2) || proof.Matches("MAIN", "TARGET", 2, 2) || proof.Matches("MAIN", "TARGET", 1, 3) {
		t.Fatal("FORM proof crossed its source context")
	}
}
