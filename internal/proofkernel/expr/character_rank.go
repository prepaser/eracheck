package expr

import (
	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func RuntimeCharacterVariableRank(name string) (int, bool) {
	return RuntimeCharacterVariableRankWithPolicy(name, policy.DefaultNamePolicy())
}

func RuntimeCharacterVariableRankWithPolicy(name string, names NamePolicy) (int, bool) {
	names = names.Effective()
	if names.Match(NameVariables) == policy.NameMatchUnknown {
		name = key(name)
	} else {
		var ok bool
		name, ok = names.Normalize(NameVariables, name)
		if !ok {
			return 0, false
		}
	}
	contract, ok := contracts.SystemVariable(name)
	if !ok || contract.Storage != contracts.VariableCharacter || contract.Rank == 0 {
		return 0, false
	}
	return int(contract.Rank), true
}
