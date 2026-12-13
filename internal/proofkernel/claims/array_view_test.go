package claims

import (
	"testing"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
)

func TestArrayDeclarationAndGeneratedShapeClaims(t *testing.T) {
	declaration := proofsource.ArrayDeclarationWitness{
		Source: "#DIM A,3", File: "MAIN.ERH", Line: 1, Name: "A", Dimension: 1,
		Size: 3, Dimensions: []int{3}, Digest: sourceDigest("#DIM A,3"),
	}
	if !CertifiesArrayAggregateDeclaration(declaration) {
		t.Fatal("valid array declaration was rejected")
	}
	if CertifiesArrayAggregateDeclaration(proofsource.ArrayDeclarationWitness{Source: "#DIM A,4", File: "MAIN.ERH", Line: 1, Name: "A", Dimension: 1, Size: 3, Dimensions: []int{3}, Digest: sourceDigest("#DIM A,4")}) {
		t.Fatal("mutated array declaration was accepted")
	}
	declaration, catalog := bindArrayTestAuthority(t, declaration)
	proof, ok := IssueArrayDeclarationProof(declaration, defaultNamePolicy())
	if !ok || !proof.Valid() {
		t.Fatal("array declaration proof was not issued")
	}
	changed := declaration
	changed.Size = 4
	if proof.Matches(evidenceInput(changed, defaultNamePolicy(), catalog.SourceRevision())) {
		t.Fatal("array declaration proof accepted changed bounds")
	}
}

func evidenceInput(witness proofsource.ArrayDeclarationWitness, policy NamePolicy, digest string) evidence.ArrayDeclarationProofInput {
	return evidence.ArrayDeclarationProofInput{Source: witness.Source, SourceSHA256: sourceDigest(witness.Source), File: witness.File, Name: witness.Name, Line: witness.Line, Dimension: witness.Dimension, Size: witness.Size, Dimensions: witness.Dimensions, String: witness.String, CharacterData: witness.CharacterData, PolicyRevision: policy.Revision(), CatalogDigest: digest}
}

func TestArrayDeclarationProofAuthenticatesStringDimensions(t *testing.T) {
	const source = "#DIMS A,3"
	witness := proofsource.ArrayDeclarationWitness{Source: source, File: "MAIN.ERH", Line: 1, Name: "A", Dimension: 1,
		Size: 3, String: true, Digest: sourceDigest(source)}
	witness, _ = bindArrayTestAuthority(t, witness)
	proof, ok := IssueArrayDeclarationProof(witness, defaultNamePolicy())
	if !ok || !proof.StringValue() || proof.Size() != 3 || len(proof.Dimensions()) != 1 {
		t.Fatal("valid string declaration did not produce dimension evidence")
	}
	witness.Size = 100
	if _, ok := IssueArrayDeclarationProof(witness, defaultNamePolicy()); ok {
		t.Fatal("forged dimensions accepted")
	}
	witness.Size = 3
	witness.String = false
	if _, ok := IssueArrayDeclarationProof(witness, defaultNamePolicy()); ok {
		t.Fatal("string declaration accepted as numeric")
	}
}

func bindArrayTestAuthority(t *testing.T, witness proofsource.ArrayDeclarationWitness) (proofsource.ArrayDeclarationWitness, *proofsource.DeclarationCatalog) {
	t.Helper()
	reader := declarationCatalogReader{paths: []string{witness.File}, files: [][]proofsource.Line{{
		{ID: 1, Line: 1, Text: witness.Source, Active: true},
		{ID: 2, Line: 2, Text: "@MAIN", Active: true},
	}}}
	catalog := proofsource.CompileDeclarations(reader, defaultNamePolicy())
	authority, ok := catalog.IssueArrayDeclaration("", witness)
	if !ok {
		t.Fatal("array source authority was not issued")
	}
	witness.SourceAuthority = &authority
	return witness, catalog
}
