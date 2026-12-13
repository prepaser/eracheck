package engine

import (
	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"

	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"

	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"
)

type compactConstantState uint8

const (
	compactConstantUnknown compactConstantState = iota
	compactConstantKnown
	compactConstantFault
)

type compactConstantResult struct {
	value value2.Value
	state compactConstantState
}

func boolean(value bool) int {
	if value {
		return 1
	}
	return 0
}
func compactKnown(value value2.Value) compactConstantResult {
	return compactConstantResult{value: value, state: compactConstantKnown}
}

func compactUnknown() compactConstantResult {
	return compactConstantResult{value: Unknown(), state: compactConstantUnknown}
}

func compactFault() compactConstantResult {
	return compactConstantResult{value: Unknown(), state: compactConstantFault}
}

func evalCompactSourceConstantResult(expression summaryExprRef) compactConstantResult {
	return evalCompactSourceConstantResultWithConstants(expression, nil)
}

func evalCompactSourceConstantResultWithConstants(expression summaryExprRef, constants map[string]int, policies ...policy2.NamePolicy) compactConstantResult {
	policy := defaultNamePolicy()
	if len(policies) != 0 {
		policy = policies[0]
	}
	if !expression.valid() {
		return compactUnknown()
	}
	node := expression.node()
	switch node.kind {
	case sourceIdentifier:
		name, nameOK := policy.Normalize(policy2.NameVariables, expression.symbol())
		if value, ok := constants[name]; nameOK && ok {
			return compactKnown(Constant(value))
		}
		return compactUnknown()
	case sourceInteger:
		return compactKnown(Constant(node.value))
	case sourceString:
		return compactKnown(String(expression.symbol()))
	case sourceUnary:
		return evalCompactUnaryResultWithConstants(expression, node, constants, policy)
	case sourceBinary:
		return evalCompactBinaryResultWithConstants(expression, node, constants, policy)
	case sourceConditional:
		return evalCompactConditionalResultWithConstants(expression, node, constants, policy)
	default:
		return compactUnknown()
	}
}

func evalCompactUnaryResultWithConstants(expression summaryExprRef, node summaryExprNode, constants map[string]int, policy policy2.NamePolicy) compactConstantResult {
	operand := evalCompactSourceConstantResultWithConstants(expression.child(node.left), constants, policy)
	return compactUnaryResult(expression.symbol(), operand)
}

func evalCompactBinaryResultWithConstants(expression summaryExprRef, node summaryExprNode, constants map[string]int, policy policy2.NamePolicy) compactConstantResult {
	operator := expression.symbol()
	if operator == "/" || operator == "%" {
		right := evalCompactSourceConstantResultWithConstants(expression.child(node.right), constants, policy)
		if right.state == compactConstantFault || right.state == compactConstantKnown && right.value == Constant(0) {
			return compactFault()
		}
		left := evalCompactSourceConstantResultWithConstants(expression.child(node.left), constants, policy)
		return compactBinaryResult(operator, left, right)
	}
	left := evalCompactSourceConstantResultWithConstants(expression.child(node.left), constants, policy)
	if left.state != compactConstantKnown {
		return left
	}
	if value, skipped := pksyntax.ShortCircuit(operator, left.value); skipped {
		return compactKnown(value)
	}
	right := evalCompactSourceConstantResultWithConstants(expression.child(node.right), constants, policy)
	return compactBinaryResult(operator, left, right)
}

func evalCompactConditionalResultWithConstants(expression summaryExprRef, node summaryExprNode, constants map[string]int, policy policy2.NamePolicy) compactConstantResult {
	condition := evalCompactSourceConstantResultWithConstants(expression.child(node.left), constants, policy)
	if condition.state != compactConstantKnown {
		return condition
	}
	if condition.value.Kind != value2.IntegerValue || !condition.value.Constant() {
		return compactUnknown()
	}
	if condition.value.Min != 0 {
		return evalCompactSourceConstantResultWithConstants(expression.child(node.right), constants, policy)
	}
	return evalCompactSourceConstantResultWithConstants(expression.child(node.third), constants, policy)
}
