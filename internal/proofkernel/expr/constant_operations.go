package expr

import pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"

func compactResult(value Value, known bool) compactConstantResult {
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
		if right.state == compactConstantKnown && right.value == Constant(0) && left.value.Kind != StringValue {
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
		if left.value.Kind != IntegerValue || right.value.Kind != IntegerValue {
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

// Certificate validity is separate from whether an authenticated fact has a
// known value. Observation certificates may need only an evaluated array index.
func replayUnaryValue(operator string, value Value, valid bool) (Value, bool) {
	if !valid {
		return Unknown(), false
	}
	if !value.Tracked() {
		return Unknown(), true
	}
	if operator == "++" || operator == "--" || operator == "++post" || operator == "--post" {
		if !value.Known() {
			return Unknown(), false
		}
		delta := 1
		if operator == "--" || operator == "--post" {
			delta = -1
		}
		minimum, minimumOK := pkvalue.CheckedAdd(value.Min, delta)
		maximum, maximumOK := pkvalue.CheckedAdd(value.Max, delta)
		if !minimumOK || !maximumOK {
			return Unknown(), false
		}
		if operator == "++post" || operator == "--post" {
			return value, true
		}
		return Interval(minimum, maximum), true
	}
	result := compactUnaryResult(operator, compactKnown(value))
	return result.value, result.state == compactConstantKnown
}

func replayBinaryValues(operator string, left Value, leftValid bool, right Value, rightValid bool) (Value, bool) {
	if !leftValid || !rightValid {
		return Unknown(), false
	}
	if left.Tracked() && right.Tracked() {
		result := compactBinaryResult(operator, compactKnown(left), compactKnown(right))
		return result.value, result.state == compactConstantKnown
	}
	if operator == "/" || operator == "%" {
		if !right.Known() || right.Min <= 0 && right.Max >= 0 || right.Min <= -1 && right.Max >= -1 {
			return Unknown(), false
		}
	}
	return binary(operator, left, right), true
}

type compactConstantState uint8

const (
	compactConstantUnknown compactConstantState = iota
	compactConstantKnown
	compactConstantFault
)

type compactConstantResult struct {
	value Value
	state compactConstantState
}

func compactKnown(value Value) compactConstantResult {
	return compactConstantResult{value: value, state: compactConstantKnown}
}

func compactUnknown() compactConstantResult {
	return compactConstantResult{value: Unknown(), state: compactConstantUnknown}
}

func compactFault() compactConstantResult {
	return compactConstantResult{value: Unknown(), state: compactConstantFault}
}
