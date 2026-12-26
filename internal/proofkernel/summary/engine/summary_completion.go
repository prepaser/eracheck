package engine

import (
	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"

	contracts "github.com/prepaser/eracheck/internal/proofkernel/contracts"

	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func summaryOperationFault(op summaryOperation, operands []summaryExprRef, function SummaryFunction, states map[string]summaryState) bool {
	if op.inactive {
		return false
	}
	possible := summaryArithmeticFaultPossible(op.expression)
	if op.assignment.valid {
		possible = op.assignment.operator == "/=" || op.assignment.operator == "%=" ||
			summaryArithmeticFaultPossible(op.assignment.target) || summaryArithmeticFaultPossible(op.assignment.value)
	}
	for _, operand := range operands {
		possible = possible || summaryArithmeticFaultPossible(operand)
	}
	if !possible {
		return false
	}
	parameters := summaryFunctionParameterTargets(function)
	fault := func(expression summaryExprRef) bool {
		return summaryExpressionFault(expression, parameters, function.RefParameters, states, function.Profile)
	}
	if op.assignment.valid {
		assignment := op.assignment
		if fault(assignment.target) || fault(assignment.value) {
			return true
		}
		if assignment.operator == "/=" || assignment.operator == "%=" {
			left := evalSummaryResult(assignment.target, parameters, nil, function.RefParameters, states, function.Profile)
			right := evalSummaryResult(assignment.value, parameters, nil, function.RefParameters, states, function.Profile)
			return pksyntax.BinaryResult(assignment.operator[:1], left, right).State == pksyntax.ConstantFault
		}
		return false
	}
	if op.command == "RETURNF" {
		return fault(op.expression)
	}
	for _, expression := range operands {
		if fault(expression) {
			return true
		}
	}
	return false
}

func summaryExpressionFault(
	expression summaryExprRef,
	parameters []string,
	refs []bool,
	states map[string]summaryState,
	profile value2.EngineProfile,
) bool {
	if !expression.valid() {
		return false
	}
	result := evalSummaryResult(expression, parameters, nil, refs, states, profile)
	if result.State == pksyntax.ConstantFault {
		return true
	}
	node := expression.node()
	switch node.kind {
	case sourceUnary:
		return summaryExpressionFault(expression.child(node.left), parameters, refs, states, profile)
	case sourceBinary:
		if expression.symbol() == "/" || expression.symbol() == "%" {
			right := expression.child(node.right)
			if summaryExpressionFault(right, parameters, refs, states, profile) {
				return true
			}
			divisor := evalSummaryResult(right, parameters, nil, refs, states, profile)
			if divisor.State == pksyntax.ConstantKnown && divisor.Value == Constant(0) {
				return true
			}
		}
		left := expression.child(node.left)
		if summaryExpressionFault(left, parameters, refs, states, profile) {
			return true
		}
		leftResult := evalSummaryResult(left, parameters, nil, refs, states, profile)
		if leftResult.State == pksyntax.ConstantKnown {
			if _, skipped := pksyntax.ShortCircuit(expression.symbol(), leftResult.Value); skipped {
				return false
			}
		} else if contracts.BinaryFor(expression.symbol()).Lazy {
			return false
		}
		return summaryExpressionFault(expression.child(node.right), parameters, refs, states, profile)
	case sourceConditional:
		condition := expression.child(node.left)
		if summaryExpressionFault(condition, parameters, refs, states, profile) {
			return true
		}
		conditionResult := evalSummaryResult(condition, parameters, nil, refs, states, profile)
		if conditionResult.State != pksyntax.ConstantKnown || !conditionResult.Value.Constant() {
			return summaryExpressionFault(expression.child(node.right), parameters, refs, states, profile) &&
				summaryExpressionFault(expression.child(node.third), parameters, refs, states, profile)
		}
		if conditionResult.Value.Min != 0 {
			return summaryExpressionFault(expression.child(node.right), parameters, refs, states, profile)
		}
		return summaryExpressionFault(expression.child(node.third), parameters, refs, states, profile)
	case sourceArray, sourceCall:
		for index := range int(node.count) {
			if summaryArgumentEvaluation(expression, node, index, parameters, refs, states, profile) == ArgumentMustEvaluate &&
				summaryExpressionFault(expression.arg(index), parameters, refs, states, profile) {
				return true
			}
		}
	}
	return false
}

func summaryArithmeticFaultPossible(expression summaryExprRef) bool {
	if !expression.valid() {
		return false
	}
	node := expression.node()
	switch node.kind {
	case sourceBinary:
		return expression.symbol() == "/" || expression.symbol() == "%" ||
			summaryArithmeticFaultPossible(expression.child(node.left)) || summaryArithmeticFaultPossible(expression.child(node.right))
	case sourceUnary:
		return summaryArithmeticFaultPossible(expression.child(node.left))
	case sourceConditional:
		return summaryArithmeticFaultPossible(expression.child(node.left)) ||
			summaryArithmeticFaultPossible(expression.child(node.right)) || summaryArithmeticFaultPossible(expression.child(node.third))
	case sourceArray, sourceCall:
		for index := range int(node.count) {
			if summaryArithmeticFaultPossible(expression.arg(index)) {
				return true
			}
		}
	}
	return false
}
