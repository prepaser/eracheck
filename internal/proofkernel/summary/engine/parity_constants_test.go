package engine

import (
	"fmt"
	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"testing"

	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestCompactConstantResultDistinguishesFaultUnknownAndKnown(t *testing.T) {
	tests := []struct {
		source string
		state  pksyntax.ConstantState
		value  value2.Value
	}{
		{"1 + 2", pksyntax.ConstantKnown, Constant(3)},
		{"1 / 0", pksyntax.ConstantFault, Unknown()},
		{"1 % 0", pksyntax.ConstantFault, Unknown()},
		{"9223372036854775807 + 1", pksyntax.ConstantKnown, Constant(minInt())},
		{"0 && (1 / 0)", pksyntax.ConstantKnown, Constant(0)},
		{"1 || (1 / 0)", pksyntax.ConstantKnown, Constant(1)},
		{"2 && 3", pksyntax.ConstantKnown, Constant(1)},
		{"0 || 3", pksyntax.ConstantKnown, Constant(1)},
		{"UNKNOWN && 0", pksyntax.ConstantUnknown, Unknown()},
		{"UNKNOWN && (1 / 0)", pksyntax.ConstantUnknown, Unknown()},
		{"(9223372036854775807 + 1) && 0", pksyntax.ConstantKnown, Constant(0)},
		{"(-9223372036854775807 - 1) / -1", pksyntax.ConstantFault, Unknown()},
		{`"text" && 0`, pksyntax.ConstantUnknown, Unknown()},
		{"0 !& (1 / 0)", pksyntax.ConstantKnown, Constant(1)},
		{"1 !| (1 / 0)", pksyntax.ConstantKnown, Constant(0)},
		{"1 ? 3 # (1 / 0)", pksyntax.ConstantKnown, Constant(3)},
		{"0 ? (1 / 0) # 4", pksyntax.ConstantKnown, Constant(4)},
	}
	for _, test := range tests {
		var result pksyntax.ConstantResult
		ok := withSourceExpression(test.source, func(expression summaryExprRef) bool {
			result = evalCompactSourceConstantResult(expression)
			return true
		})
		if !ok || result.State != test.state || result.Value != test.value {
			t.Errorf("%q: got state=%d value=%+v, want state=%d value=%+v", test.source, result.State, result.Value, test.state, test.value)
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
		state  pksyntax.ConstantState
		value  value2.Value
	}{
		{"1 / ZERO", pksyntax.ConstantFault, Unknown()},
		{"0 && (1 / ZERO)", pksyntax.ConstantKnown, Constant(0)},
		{"1 && (1 / ZERO)", pksyntax.ConstantFault, Unknown()},
		{"0 ? (1 / ZERO) # 3", pksyntax.ConstantKnown, Constant(3)},
		{"MAX + 1", pksyntax.ConstantKnown, Constant(minInt())},
		{"(MAX + 1) && 0", pksyntax.ConstantKnown, Constant(0)},
	} {
		var got pksyntax.ConstantResult
		if !withSourceExpression(test.source, func(expression summaryExprRef) bool {
			got = evalCompactSourceConstantResultWithConstants(expression, constants)
			return true
		}) {
			t.Fatalf("failed to parse %q", test.source)
		}
		if got.State != test.state || got.Value != test.value {
			t.Errorf("%q: got state=%d value=%+v, want state=%d value=%+v", test.source, got.State, got.Value, test.state, test.value)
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
					want   pksyntax.ConstantResult
				}{
					{"0 && (%s)", concreteLogicalResult("&&", pksyntax.KnownConstant(Constant(0)), arithmetic)},
					{"1 && (%s)", concreteLogicalResult("&&", pksyntax.KnownConstant(Constant(1)), arithmetic)},
					{"0 || (%s)", concreteLogicalResult("||", pksyntax.KnownConstant(Constant(0)), arithmetic)},
					{"1 || (%s)", concreteLogicalResult("||", pksyntax.KnownConstant(Constant(1)), arithmetic)},
					{"0 !& (%s)", concreteLogicalResult("!&", pksyntax.KnownConstant(Constant(0)), arithmetic)},
					{"1 !& (%s)", concreteLogicalResult("!&", pksyntax.KnownConstant(Constant(1)), arithmetic)},
					{"0 !| (%s)", concreteLogicalResult("!|", pksyntax.KnownConstant(Constant(0)), arithmetic)},
					{"1 !| (%s)", concreteLogicalResult("!|", pksyntax.KnownConstant(Constant(1)), arithmetic)},
					{"(%s) && 0", concreteLogicalResult("&&", arithmetic, pksyntax.KnownConstant(Constant(0)))},
					{"(%s) || 1", concreteLogicalResult("||", arithmetic, pksyntax.KnownConstant(Constant(1)))},
					{"(%s) !& 0", concreteLogicalResult("!&", arithmetic, pksyntax.KnownConstant(Constant(0)))},
					{"(%s) !| 1", concreteLogicalResult("!|", arithmetic, pksyntax.KnownConstant(Constant(1)))},
					{"0 ? (%s) # 7", concreteConditionalResult(0, arithmetic, pksyntax.KnownConstant(Constant(7)))},
					{"1 ? (%s) # 7", concreteConditionalResult(1, arithmetic, pksyntax.KnownConstant(Constant(7)))},
					{"0 ? 7 # (%s)", concreteConditionalResult(0, pksyntax.KnownConstant(Constant(7)), arithmetic)},
					{"1 ? 7 # (%s)", concreteConditionalResult(1, pksyntax.KnownConstant(Constant(7)), arithmetic)},
				} {
					assertConcreteConstantResult(t, fmt.Sprintf(test.format, expression), test.want)
				}
			}
		}
	}
}

func concreteArithmeticResult(left, right int, operator string) pksyntax.ConstantResult {
	if right == 0 {
		return pksyntax.ConstantResult{State: pksyntax.ConstantFault}
	}
	if operator == "/" {
		return pksyntax.KnownConstant(Constant(left / right))
	}
	return pksyntax.KnownConstant(Constant(left % right))
}

func concreteLogicalResult(operator string, left, right pksyntax.ConstantResult) pksyntax.ConstantResult {
	if left.State == pksyntax.ConstantFault {
		return left
	}
	if left.State != pksyntax.ConstantKnown || left.Value.Kind != value2.IntegerValue {
		return pksyntax.UnknownConstant()
	}
	truthy := left.Value.Min != 0
	if operator == "&&" && !truthy || operator == "||" && truthy || operator == "!&" && !truthy || operator == "!|" && truthy {
		if operator == "!&" || operator == "!|" {
			return pksyntax.KnownConstant(Constant(1 - boolean(operator == "!|")))
		}
		return pksyntax.KnownConstant(Constant(boolean(operator == "||")))
	}
	if right.State != pksyntax.ConstantKnown {
		return right
	}
	if right.Value.Kind != value2.IntegerValue {
		return pksyntax.UnknownConstant()
	}
	rightTruthy := right.Value.Min != 0
	if operator == "!&" || operator == "!|" {
		return pksyntax.KnownConstant(Constant(boolean(!rightTruthy)))
	}
	return pksyntax.KnownConstant(Constant(boolean(rightTruthy)))
}

func concreteConditionalResult(condition int, yes, no pksyntax.ConstantResult) pksyntax.ConstantResult {
	if condition != 0 {
		return yes
	}
	return no
}

func assertConcreteConstantResult(t *testing.T, source string, want pksyntax.ConstantResult) {
	t.Helper()
	var got pksyntax.ConstantResult
	if !withSourceExpression(source, func(expression summaryExprRef) bool {
		got = evalCompactSourceConstantResult(expression)
		return true
	}) {
		t.Fatalf("failed to parse %q", source)
	}
	if got.State != want.State || got.Value != want.Value {
		t.Errorf("%q: got state=%d value=%+v, want state=%d value=%+v", source, got.State, got.Value, want.State, want.Value)
	}
}
