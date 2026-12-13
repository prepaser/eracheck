package source

import (
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"strings"
)

func CertifiesArrayDeclarationWithPolicy(witness ArrayDeclarationWitness, policies ...policy.NamePolicy) bool {
	names := policy.DefaultNamePolicy()
	if len(policies) != 0 {
		names = policies[0]
	}
	if witness.Source == "" || witness.File == "" || witness.Line <= 0 || witness.Digest != TextDigest(witness.Source) || witness.CharacterData || sourceDeclarationIsCharacterData(witness.Source) {
		return false
	}
	if witness.SourceAuthority != nil && !witness.SourceAuthority.Valid(witness) {
		return false
	}
	name, dimensions, stringArray, ok := sourceArrayDeclarationWithEvidenceType(witness.Source, witness.DimensionEvidence, names)
	if declared := summaryDeclarationName(witness.Source, names); declared != "" {
		name = declared
	}
	if !binarySaveAdmitted(witness, len(dimensions)) {
		return false
	}
	provided := arrayWitnessDimensions(witness)
	return ok && names.Equal(policy.NameVariables, name, witness.Name) && len(dimensions) == 1 && witness.Dimension == 1 && witness.Size > 0 && witness.String == stringArray && len(provided) == 1 && provided[0] == dimensions[0]
}

func CertifiesSummaryArrayDeclarationWithPolicy(witness ArrayDeclarationWitness, policies ...policy.NamePolicy) bool {
	names := policy.DefaultNamePolicy()
	if len(policies) != 0 {
		names = policies[0]
	}
	if witness.Source == "" || witness.File == "" || witness.Line <= 0 || witness.Digest != TextDigest(witness.Source) || witness.CharacterData || sourceDeclarationIsCharacterData(witness.Source) {
		return false
	}
	if witness.SourceAuthority != nil && !witness.SourceAuthority.Valid(witness) {
		return false
	}
	name, dimensions, stringArray, ok := sourceArrayDeclarationWithEvidenceType(witness.Source, witness.DimensionEvidence, names)
	if !ok || !names.Equal(policy.NameVariables, name, witness.Name) || len(dimensions) == 0 || len(dimensions) > 2 || witness.String || stringArray {
		return false
	}
	if !binarySaveAdmitted(witness, len(dimensions)) {
		return false
	}
	provided := arrayWitnessDimensions(witness)
	if len(provided) != len(dimensions) || witness.Dimension != len(provided) {
		return false
	}
	for index, size := range dimensions {
		if size <= 0 || provided[index] != size {
			return false
		}
	}
	return true
}

func CertifiesArrayAggregateDeclaration(declaration ArrayDeclarationWitness, policies ...policy.NamePolicy) bool {
	return !declaration.String && CertifiesArrayValueDeclaration(declaration, policies...)
}

func CertifiesArrayValueDeclaration(declaration ArrayDeclarationWitness, policies ...policy.NamePolicy) bool {
	names := policy.DefaultNamePolicy()
	if len(policies) != 0 {
		names = policies[0]
	}
	if declaration.Source == "" || declaration.File == "" || declaration.Line <= 0 || declaration.Digest != TextDigest(declaration.Source) {
		return false
	}
	if declaration.SourceAuthority != nil && !declaration.SourceAuthority.Valid(declaration) {
		return false
	}
	name, dimensions, stringArray, ok := sourceArrayDeclarationWithEvidenceType(declaration.Source, declaration.DimensionEvidence, names)
	if !ok || !names.Equal(policy.NameVariables, name, declaration.Name) || stringArray != declaration.String || sourceDeclarationIsCharacterData(declaration.Source) != declaration.CharacterData {
		return false
	}
	if !binarySaveAdmitted(declaration, len(dimensions)) {
		return false
	}
	provided := arrayWitnessDimensions(declaration)
	if len(dimensions) == 0 || len(dimensions) != len(provided) || declaration.Dimension != len(dimensions) {
		return false
	}
	if declaration.CharacterData {
		if len(dimensions) > 2 {
			return false
		}
	} else if len(dimensions) > 3 {
		return false
	}
	for index, size := range dimensions {
		if size <= 0 || provided[index] != size {
			return false
		}
	}
	return declaration.Size == dimensions[0]
}

func DeclarationDimensions(witness ArrayDeclarationWitness) []int {
	return append([]int(nil), arrayWitnessDimensions(witness)...)
}

func sourceDimensionCount(source string) int {
	_, rest := declarationCommand(source)
	before, _, _ := strings.Cut(rest, "=")
	parts, ok := syntax.SplitTopLevel(before)
	if !ok {
		return 2
	}
	return len(parts) - 1
}

func sourceNeedsBinarySave(source string, dimensions int) bool {
	command, rest := declarationCommand(source)
	before, _, _ := strings.Cut(rest, ",")
	before, _, _ = strings.Cut(before, "=")
	var save, character bool
	for _, field := range strings.Fields(before) {
		switch key(field) {
		case "SAVEDATA":
			save = true
		case "CHARADATA":
			character = true
		}
	}
	return save && (character || command == "#DIMS" && dimensions > 1)
}

func binarySaveAdmitted(witness ArrayDeclarationWitness, dimensions int) bool {
	if !sourceNeedsBinarySave(witness.Source, dimensions) {
		return true
	}
	return witness.SourceAuthority != nil && witness.SourceAuthority.catalog != nil && witness.SourceAuthority.catalog.binarySave == 2 && binarySaveMode(witness.SourceAuthority.catalog.reader) == 2
}
