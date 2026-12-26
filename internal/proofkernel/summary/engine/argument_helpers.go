package engine

import (
	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

const ArgumentMustEvaluate = expr.ArgumentMustEvaluate

func summaryArgumentContext(expression summaryExprRef, parameters []string, refs []bool, states map[string]summaryState, profile value.EngineProfile) expr.ArgumentEvaluationContext {
	return expr.ArgumentEvaluationContext{Profile: profile, ValueAt: func(index int) (value.Value, bool) {
		result := evalSummaryResult(expression.arg(index), parameters, nil, refs, states, profile)
		return result.Value, result.State == pksyntax.ConstantKnown
	}}
}

func summaryArgumentEvaluation(expression summaryExprRef, node summaryExprNode, index int, parameters []string, refs []bool, states map[string]summaryState, profile value.EngineProfile) expr.ArgumentEvaluation {
	if node.kind == sourceArray {
		return ArgumentMustEvaluate
	}
	name, known := expression.arena.policy.Normalize(policy.NameFunctions, expression.symbol())
	if !known {
		return expr.ArgumentMayEvaluate
	}
	if _, user := states[name]; user {
		return ArgumentMustEvaluate
	}
	if expression.arena.shadowed[name] {
		return expr.ArgumentMayEvaluate
	}
	contract, known := verifierContractForCall(name, contracts.VerifierMethodKind, profile, int(node.count))
	if !known {
		return expr.ArgumentMayEvaluate
	}
	switch contract.ArgumentPolicy {
	case "eager":
		return ArgumentMustEvaluate
	case "eager-prefix":
		if contracts.BuiltinActivationGuarded(name) {
			return expr.ArgumentMayEvaluate
		}
		if contracts.HasGraphicsGuards(name) {
			return expr.BuiltinArgumentEvaluation(name, index, int(node.count), summaryArgumentContext(expression, parameters, refs, states, profile))
		}
		if name == "REGEXPMATCH" && node.count == 4 && index == 3 {
			return expr.ArgumentSkipped
		}
		if name == "REPLACE" && node.count == 4 && index == 2 {
			r := evalSummaryResult(expression.arg(3), parameters, nil, refs, states, profile)
			if r.State == pksyntax.ConstantKnown && r.Value == Constant(1) {
				return expr.ArgumentSkipped
			}
		}
		if index == 0 {
			return ArgumentMustEvaluate
		}
		return expr.ArgumentMayEvaluate
	default:
		return expr.ArgumentSkipped
	}
}

func summaryCallArgumentLimits(
	expression summaryExprRef,
	node summaryExprNode,
	states map[string]summaryState,
	profile value.EngineProfile,
) (int, int) {
	count := int(node.count)
	if node.kind != sourceCall || count < 2 {
		return count, count
	}
	name, ok := expression.arena.policy.Normalize(policy.NameFunctions, expression.symbol())
	if !ok || expression.arena.shadowed[name] {
		return count, count
	}
	if _, user := states[name]; user {
		return count, count
	}
	required, possible, guarded := expr.GraphicsArgumentCounts(name, count, summaryArgumentContext(expression, nil, nil, states, profile))
	if !guarded {
		return count, count
	}
	return required, possible
}
