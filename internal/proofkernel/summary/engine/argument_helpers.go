package engine

import (
	contracts "github.com/prepaser/eracheck/internal/proofkernel/contracts"
	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"

	"math"

	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"
)

type ArgumentEvaluation uint8

const (
	ArgumentSkipped ArgumentEvaluation = iota
	ArgumentMayEvaluate
	ArgumentMustEvaluate
)

type ArgumentEvaluationContext struct {
	Eager   int
	ValueAt func(int) (value2.Value, bool)
}

func BuiltinArgumentEvaluation(name string, index, count int, context ArgumentEvaluationContext) ArgumentEvaluation {
	if index < 0 || index >= count {
		return ArgumentSkipped
	}
	if contracts.BuiltinActivationGuarded(name) {
		return ArgumentMayEvaluate
	}
	if name == "REGEXPMATCH" && count == 4 && index == 3 {
		return ArgumentSkipped
	}
	if name == "REPLACE" && count == 4 && index == 2 && context.ValueAt != nil {
		value, known := context.ValueAt(3)
		if known && value.Kind == value2.IntegerValue && value.Constant() && value.Min == 1 {
			return ArgumentSkipped
		}
	}
	if name == "GCLEAR" && count >= 2 && index == 1 && context.ValueAt != nil {
		value, known := context.ValueAt(0)
		if known && value.Kind == value2.IntegerValue && value.Known() && value.Min >= 0 && value.Max <= math.MaxInt32 {
			return ArgumentMustEvaluate
		}
	}
	if name == "CBGSETBUTTONSPRITE" && count >= 6 && index > 0 && index < 6 && context.ValueAt != nil {
		value, known := context.ValueAt(0)
		if known && value.Kind == value2.IntegerValue && value.Known() && value.Min >= 0 && value.Max <= 0xffffff {
			return ArgumentMustEvaluate
		}
	}
	if context.Eager > 0 && index < context.Eager {
		return ArgumentMustEvaluate
	}
	return ArgumentMayEvaluate
}

func summaryArgumentEvaluation(expression summaryExprRef, node summaryExprNode, index int, parameters []string, refs []bool, states map[string]summaryState, profile value2.EngineProfile) ArgumentEvaluation {
	if node.kind == sourceArray {
		return ArgumentMustEvaluate
	}
	name, known := expression.arena.policy.Normalize(policy2.NameFunctions, expression.symbol())
	if !known {
		return ArgumentMayEvaluate
	}
	if _, user := states[name]; user {
		return ArgumentMustEvaluate
	}
	contract, known := verifierContractForCall(name, contracts.VerifierMethodKind, profile, int(node.count))
	if !known {
		return ArgumentMayEvaluate
	}
	switch contract.ArgumentPolicy {
	case "eager":
		return ArgumentMustEvaluate
	case "eager-prefix":
		context := ArgumentEvaluationContext{Eager: 1}
		context.ValueAt = func(index int) (value2.Value, bool) {
			result := evalSummaryResult(expression.arg(index), parameters, nil, refs, states, profile)
			return result.value, result.state == compactConstantKnown
		}
		return BuiltinArgumentEvaluation(name, index, int(node.count), context)
	default:
		return ArgumentSkipped
	}
}
