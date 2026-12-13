package evidence

import "testing"

func TestArrayDeclarationProofBindsShape(t *testing.T) {
	input := ArrayDeclarationProofInput{Source: "#DIM A,3", SourceSHA256: "e31f14f3b24a3b73d7e5e574c9a77bc4a9774d0f0c083cdd75cc627404804e20", File: "MAIN.ERB", Name: "A", Line: 1, Dimension: 1, Size: 3, Dimensions: []int{3}, PolicyRevision: "policy", CatalogDigest: "test", Authority: func() bool { return true }, Consumer: func(string) bool { return true }}
	proof, ok := IssueArrayDeclarationProof(input)
	if !ok || !proof.Valid() || !proof.Matches(input) {
		t.Fatal("valid array declaration proof was rejected")
	}
	input.Size = 4
	if proof.Matches(input) {
		t.Fatal("array declaration proof accepted changed size")
	}
}
