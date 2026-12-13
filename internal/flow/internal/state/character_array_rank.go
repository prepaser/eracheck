package state

import (
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"strings"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func DeclaredCharacterArrayRank(reader Reader, base string) (rank int, declared bool) {
	if reader == nil || strings.TrimSpace(base) == "" {
		return 0, false
	}
	policy := ReaderIdentifierPolicy(reader)
	canonical, ok := policy.Normalize(pkpolicy.NameVariables, strings.TrimSpace(base))
	if !ok || canonical == "" {
		return 0, false
	}
	metadata, found := reader.LookupFact(NewFactKey(flowvalue.AbstractCharacterArrayMetadataPrefix))
	if found {
		if rank, declared := flowvalue.CharacterArrayMetadataRank(metadata, canonical); declared {
			return rank, true
		}
	}
	return 0, false
}
