package expr

import (
	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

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
	result := pksyntax.UnaryResult(operator, pksyntax.KnownConstant(value))
	return result.Value, result.State == pksyntax.ConstantKnown
}

func replayBinaryValues(operator string, left Value, leftValid bool, right Value, rightValid bool) (Value, bool) {
	if !leftValid || !rightValid {
		return Unknown(), false
	}
	if left.Tracked() && right.Tracked() {
		result := pksyntax.BinaryResult(operator, pksyntax.KnownConstant(left), pksyntax.KnownConstant(right))
		return result.Value, result.State == pksyntax.ConstantKnown
	}
	if operator == "/" || operator == "%" {
		if !right.Known() || right.Min <= 0 && right.Max >= 0 || right.Min <= -1 && right.Max >= -1 {
			return Unknown(), false
		}
	}
	return binary(operator, left, right), true
}
