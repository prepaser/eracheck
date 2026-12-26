package engine

import (
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func boolean(value bool) int {
	if value {
		return 1
	}
	return 0
}

func evalCompactSourceConstantResult(expression summaryExprRef) pksyntax.ConstantResult {
	return evalCompactSourceConstantResultWithConstants(expression, nil)
}

func evalCompactSourceConstantResultWithConstants(expression summaryExprRef, constants map[string]int, policies ...policy.NamePolicy) pksyntax.ConstantResult {
	policy := defaultNamePolicy()
	if len(policies) != 0 {
		policy = policies[0]
	}
	return pksyntax.EvaluateConstantResult(expression.syntaxRef(), constants, policy)
}

func compactResult(value value.Value, known bool) pksyntax.ConstantResult {
	if !known || !value.Tracked() {
		return pksyntax.UnknownConstant()
	}
	return pksyntax.KnownConstant(value)
}
