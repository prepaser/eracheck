package engine

import (
	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func NamedSetterTargetName(source string, policy policy2.NamePolicy, syntax policy2.SyntaxPolicy) (string, bool) {
	var name string
	ok := withSourceExpressionNamePolicy(source, policy, syntax, func(expression summaryExprRef) bool {
		if expression.node().kind != sourceIdentifier {
			return false
		}
		name = expression.symbol()
		return true
	})
	return name, ok
}

func SystemArrayShape(name string, policy policy2.NamePolicy) (rank int, character bool, ok bool) {
	canonical, normalized := policy.Normalize(policy2.NameVariables, name)
	if normalized {
		name = canonical
	}
	contract, found := summarySystemArray(name)
	if !found {
		return 0, false, false
	}
	return int(contract.rank), contract.storage == systemVariableCharacter, true
}
