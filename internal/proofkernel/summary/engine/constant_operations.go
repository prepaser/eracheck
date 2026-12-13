package engine

import value2 "github.com/prepaser/eracheck/internal/proofkernel/value"

func compactResult(value value2.Value, known bool) compactConstantResult {
	if !known || !value.Tracked() {
		return compactUnknown()
	}
	return compactKnown(value)
}

func compactUnaryResult(operator string, operand compactConstantResult) compactConstantResult {
	if operand.state != compactConstantKnown {
		return operand
	}
	return compactResult(unary(operator, operand.value), true)
}

func compactBinaryResult(operator string, left, right compactConstantResult) compactConstantResult {
	if operator == "/" || operator == "%" {
		if right.state == compactConstantFault {
			return right
		}
		if right.state == compactConstantKnown && right.value == Constant(0) && left.value.Kind != value2.StringValue {
			return compactFault()
		}
	}
	if left.state != compactConstantKnown {
		return left
	}
	if right.state != compactConstantKnown {
		return right
	}
	if operator == "/" || operator == "%" {
		if left.value.Kind != value2.IntegerValue || right.value.Kind != value2.IntegerValue {
			return compactUnknown()
		}
		if right.value.Constant() && right.value.Min == 0 {
			return compactFault()
		}
		if left.value == Constant(minInt()) && right.value == Constant(-1) {
			return compactFault()
		}
		if right.value.Min <= 0 && right.value.Max >= 0 ||
			left.value.Min == minInt() && right.value.Min <= -1 && right.value.Max >= -1 {
			return compactUnknown()
		}
	}
	return compactResult(binary(operator, left.value, right.value), true)
}
