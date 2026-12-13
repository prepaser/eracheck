package expr

import (
	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"slices"
)

type ArrayDeclarationProof = evidence.ArrayDeclarationProof

func IssueArrayDeclarationProof(witness proofsource.ArrayDeclarationWitness, policy policy2.NamePolicy, catalogDigest ...string) (ArrayDeclarationProof, bool) {
	if witness.Source == "" || witness.File == "" || witness.Line <= 0 || witness.Digest != proofsource.TextDigest(witness.Source) ||
		(witness.SourceAuthority == nil || !witness.SourceAuthority.Valid(witness)) {
		return ArrayDeclarationProof{}, false
	}
	name, dimensions, stringType, valid := proofsource.ArrayDeclarationWithEvidenceType(witness.Source, witness.DimensionEvidence, policy)
	if !valid || !policy.Equal(policy2.NameVariables, name, witness.Name) || len(dimensions) == 0 || witness.Dimension != len(dimensions) ||
		!slices.Equal(dimensions, proofsource.DeclarationDimensions(witness)) || stringType != witness.String ||
		proofsource.DeclarationIsCharacterData(witness.Source) != witness.CharacterData || witness.Size != 0 && witness.Size != dimensions[0] {
		return ArrayDeclarationProof{}, false
	}
	authority := *witness.SourceAuthority
	if authority.Catalog().Policy().Revision() != policy.Revision() {
		return ArrayDeclarationProof{}, false
	}
	digest := authority.Catalog().SourceRevision()
	if len(catalogDigest) != 0 && catalogDigest[0] != digest {
		return ArrayDeclarationProof{}, false
	}
	return evidence.IssueArrayDeclarationProof(evidence.ArrayDeclarationProofInput{
		Source: witness.Source, SourceSHA256: proofsource.TextDigest(witness.Source), File: witness.File, Name: witness.Name,
		Line: witness.Line, Dimension: witness.Dimension, Size: dimensions[0], Dimensions: dimensions,
		String: witness.String, CharacterData: witness.CharacterData, PolicyRevision: policy.Revision(), CatalogDigest: digest, Owner: authority.Owner(),
		Authority: func() bool { return authority.Valid(witness) },
		Consumer:  func(owner string) bool { return authority.ValidConsumer(owner, witness) },
		Snapshot:  authority.Catalog().HasPrivateSnapshot,
	})
}
