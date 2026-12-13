package expr

import (
	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func arrayDeclarationProofMatches(c ExprCertificate, name string, declaration proofsource.Declaration) bool {
	if declaration.Kind != proofsource.DeclarationArray || declaration.Ambiguous {
		return false
	}
	if arrays := c.zeroDivisionArrays; arrays != nil {
		if value, ok := arrays.values[name]; ok {
			return sameArrayDeclaration(value.declaration, declaration)
		}
	}
	reader, ok := c.ArrayDeclarations.(ArrayDeclarationProofReader)
	if !ok {
		return false
	}
	proof, ok := reader.LookupArrayDeclarationProof(name)
	if !ok {
		return false
	}
	return arrayDeclarationProofMatchesWithProof(c, declaration, proof)
}

func arrayDeclarationProofMatchesWithProof(c ExprCertificate, declaration proofsource.Declaration, proof evidence.ArrayDeclarationProof) bool {
	if declaration.Kind != proofsource.DeclarationArray || declaration.Ambiguous {
		return false
	}
	if !proof.ValidForOwner(c.FunctionOwner) || c.ArrayCatalogDigest == "" || c.ArrayCatalogDigest != proof.CatalogDigest() {
		return false
	}
	if proof.Owner() != "" && !c.NamePolicy.Equal(NameFunctions, proof.Owner(), c.FunctionOwner) {
		return false
	}
	return proof.Matches(evidence.ArrayDeclarationProofInput{
		Source: declaration.Source, SourceSHA256: declaration.Digest, File: declaration.File,
		Name: declaration.Name, Line: declaration.Line, Dimension: len(declaration.Dimensions),
		Size: firstDeclarationDimension(declaration.Dimensions), Dimensions: declaration.Dimensions,
		String: declaration.StringType, CharacterData: declaration.CharacterData,
		PolicyRevision: c.NamePolicy.Revision(), CatalogDigest: c.ArrayCatalogDigest, Owner: proof.Owner(),
	})
}

func summaryArrayDeclarationShape(declaration proofsource.Declaration) bool {
	return !declaration.StringType && !declaration.CharacterData && len(declaration.Dimensions) > 0 && len(declaration.Dimensions) <= 2
}

func firstDeclarationDimension(dimensions []int) int {
	if len(dimensions) == 0 {
		return 0
	}
	return dimensions[0]
}
