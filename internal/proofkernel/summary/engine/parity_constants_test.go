package engine

import (
	"fmt"
	"testing"

	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestCompactConstantResultDistinguishesFaultUnknownAndKnown(t *testing.T) {
	tests := []struct {
		source string
		state  compactConstantState
		value  value2.Value
	}{
		{"1 + 2", compactConstantKnown, Constant(3)},
		{"1 / 0", compactConstantFault, Unknown()},
		{"1 % 0", compactConstantFault, Unknown()},
		{"9223372036854775807 + 1", compactConstantUnknown, Unknown()},
		{"0 && (1 / 0)", compactConstantKnown, Constant(0)},
		{"1 || (1 / 0)", compactConstantKnown, Constant(1)},
		{"2 && 3", compactConstantKnown, Constant(1)},
		{"0 || 3", compactConstantKnown, Constant(1)},
		{"UNKNOWN && 0", compactConstantUnknown, Unknown()},
		{"UNKNOWN && (1 / 0)", compactConstantUnknown, Unknown()},
		{"(9223372036854775807 + 1) && 0", compactConstantUnknown, Unknown()},
		{"(-9223372036854775807 - 1) / -1", compactConstantFault, Unknown()},
		{`"text" && 0`, compactConstantUnknown, Unknown()},
		{"0 !& (1 / 0)", compactConstantKnown, Constant(1)},
		{"1 !| (1 / 0)", compactConstantKnown, Constant(0)},
		{"1 ? 3 # (1 / 0)", compactConstantKnown, Constant(3)},
		{"0 ? (1 / 0) # 4", compactConstantKnown, Constant(4)},
	}
	for _, test := range tests {
		var result compactConstantResult
		ok := withSourceExpression(test.source, func(expression summaryExprRef) bool {
			result = evalCompactSourceConstantResult(expression)
			return true
		})
		if !ok || result.state != test.state || result.value != test.value {
			t.Errorf("%q: got state=%d value=%+v, want state=%d value=%+v", test.source, result.state, result.value, test.state, test.value)
		}
	}
}

func TestCompactConstantValueWrapperHidesFaults(t *testing.T) {
	if !withSourceExpression("1 / 0", func(expression summaryExprRef) bool {
		value, known := evalCompactSourceConstant(expression)
		if known || value != (value2.Value{}) {
			t.Fatalf("fault was exposed as known value: %+v, %v", value, known)
		}
		return true
	}) {
		t.Fatal("division expression did not parse")
	}
}

func TestCompactConstantResultWithBoundConstantsPreservesFaults(t *testing.T) {
	constants := map[string]int{"ZERO": 0, "ONE": 1, "MAX": maxInt()}
	for _, test := range []struct {
		source string
		state  compactConstantState
		value  value2.Value
	}{
		{"1 / ZERO", compactConstantFault, Unknown()},
		{"0 && (1 / ZERO)", compactConstantKnown, Constant(0)},
		{"1 && (1 / ZERO)", compactConstantFault, Unknown()},
		{"0 ? (1 / ZERO) # 3", compactConstantKnown, Constant(3)},
		{"MAX + 1", compactConstantUnknown, Unknown()},
		{"(MAX + 1) && 0", compactConstantUnknown, Unknown()},
	} {
		var got compactConstantResult
		if !withSourceExpression(test.source, func(expression summaryExprRef) bool {
			got = evalCompactSourceConstantResultWithConstants(expression, constants)
			return true
		}) {
			t.Fatalf("failed to parse %q", test.source)
		}
		if got.state != test.state || got.value != test.value {
			t.Errorf("%q: got state=%d value=%+v, want state=%d value=%+v", test.source, got.state, got.value, test.state, test.value)
		}
	}
}

func TestCompactConstantResultConcreteFaultOrderOracle(t *testing.T) {
	for numerator := -2; numerator <= 2; numerator++ {
		for denominator := -2; denominator <= 2; denominator++ {
			for _, operator := range []string{"/", "%"} {
				arithmetic := concreteArithmeticResult(numerator, denominator, operator)
				expression := fmt.Sprintf("%d %s %d", numerator, operator, denominator)
				assertConcreteConstantResult(t, expression, arithmetic)
				for _, test := range []struct {
					format string
					want   compactConstantResult
				}{
					{"0 && (%s)", concreteLogicalResult("&&", compactKnown(Constant(0)), arithmetic)},
					{"1 && (%s)", concreteLogicalResult("&&", compactKnown(Constant(1)), arithmetic)},
					{"0 || (%s)", concreteLogicalResult("||", compactKnown(Constant(0)), arithmetic)},
					{"1 || (%s)", concreteLogicalResult("||", compactKnown(Constant(1)), arithmetic)},
					{"0 !& (%s)", concreteLogicalResult("!&", compactKnown(Constant(0)), arithmetic)},
					{"1 !& (%s)", concreteLogicalResult("!&", compactKnown(Constant(1)), arithmetic)},
					{"0 !| (%s)", concreteLogicalResult("!|", compactKnown(Constant(0)), arithmetic)},
					{"1 !| (%s)", concreteLogicalResult("!|", compactKnown(Constant(1)), arithmetic)},
					{"(%s) && 0", concreteLogicalResult("&&", arithmetic, compactKnown(Constant(0)))},
					{"(%s) || 1", concreteLogicalResult("||", arithmetic, compactKnown(Constant(1)))},
					{"(%s) !& 0", concreteLogicalResult("!&", arithmetic, compactKnown(Constant(0)))},
					{"(%s) !| 1", concreteLogicalResult("!|", arithmetic, compactKnown(Constant(1)))},
					{"0 ? (%s) # 7", concreteConditionalResult(0, arithmetic, compactKnown(Constant(7)))},
					{"1 ? (%s) # 7", concreteConditionalResult(1, arithmetic, compactKnown(Constant(7)))},
					{"0 ? 7 # (%s)", concreteConditionalResult(0, compactKnown(Constant(7)), arithmetic)},
					{"1 ? 7 # (%s)", concreteConditionalResult(1, compactKnown(Constant(7)), arithmetic)},
				} {
					assertConcreteConstantResult(t, fmt.Sprintf(test.format, expression), test.want)
				}
			}
		}
	}
}

func concreteArithmeticResult(left, right int, operator string) compactConstantResult {
	if right == 0 {
		return compactFault()
	}
	if operator == "/" {
		return compactKnown(Constant(left / right))
	}
	return compactKnown(Constant(left % right))
}

func concreteLogicalResult(operator string, left, right compactConstantResult) compactConstantResult {
	if left.state == compactConstantFault {
		return left
	}
	if left.state != compactConstantKnown || left.value.Kind != value2.IntegerValue {
		return compactUnknown()
	}
	truthy := left.value.Min != 0
	if operator == "&&" && !truthy || operator == "||" && truthy || operator == "!&" && !truthy || operator == "!|" && truthy {
		if operator == "!&" || operator == "!|" {
			return compactKnown(Constant(1 - boolean(operator == "!|")))
		}
		return compactKnown(Constant(boolean(operator == "||")))
	}
	if right.state != compactConstantKnown {
		return right
	}
	if right.value.Kind != value2.IntegerValue {
		return compactUnknown()
	}
	rightTruthy := right.value.Min != 0
	if operator == "!&" || operator == "!|" {
		return compactKnown(Constant(boolean(!rightTruthy)))
	}
	return compactKnown(Constant(boolean(rightTruthy)))
}

func concreteConditionalResult(condition int, yes, no compactConstantResult) compactConstantResult {
	if condition != 0 {
		return yes
	}
	return no
}

func assertConcreteConstantResult(t *testing.T, source string, want compactConstantResult) {
	t.Helper()
	var got compactConstantResult
	if !withSourceExpression(source, func(expression summaryExprRef) bool {
		got = evalCompactSourceConstantResult(expression)
		return true
	}) {
		t.Fatalf("failed to parse %q", source)
	}
	if got.state != want.state || got.value != want.value {
		t.Errorf("%q: got state=%d value=%+v, want state=%d value=%+v", source, got.state, got.value, want.state, want.value)
	}
}
