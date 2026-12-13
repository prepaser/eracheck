package syntax

import (
	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

type ConstantResult struct {
	Value value.Value
	State ConstantState
	zero  bool
}

func known(value value.Value) ConstantResult {
	return ConstantResult{Value: value, State: ConstantKnown}
}

func unknown() ConstantResult {
	return ConstantResult{Value: value.Unknown(), State: ConstantUnknown}
}

func fault(zero bool) ConstantResult {
	return ConstantResult{Value: value.Unknown(), State: ConstantFault, zero: zero}
}

func HasReachedConstantZeroDivision(expression Ref, constants map[string]int, names policy.NamePolicy) bool {
	result := evalConstantResult(expression, constants, names)
	return result.State == ConstantFault && result.zero
}

func evalConstant(expression Ref, constants map[string]int, names policy.NamePolicy) (value.Value, ConstantState) {
	result := evalConstantResult(expression, constants, names)
	return result.Value, result.State
}

// EvaluateResolved uses the same short-circuit and divisor order as constant
// evaluation. The resolver is called only for reached reads and invocations.
func EvaluateResolved(expression Ref, resolve func(Ref) (value.Value, bool)) ConstantResult {
	return bindings{resolve: resolve}.evaluate(expression)
}

func (r ConstantResult) ZeroDivision() bool { return r.State == ConstantFault && r.zero }

type bindings struct {
	constants map[string]int
	names     policy.NamePolicy
	resolve   func(Ref) (value.Value, bool)
}

func evalConstantResult(expression Ref, constants map[string]int, names policy.NamePolicy) ConstantResult {
	return bindings{constants: constants, names: names}.evaluate(expression)
}

func (b bindings) evaluate(expression Ref) ConstantResult {
	if !expression.Valid() {
		return unknown()
	}
	node := expression.Node()
	switch node.Kind {
	case Identifier, Array, Call:
		if b.resolve != nil {
			if v, ok := b.resolve(expression); ok {
				return known(v)
			}
		} else if node.Kind == Identifier {
			name, valid := b.names.Normalize(policy.NameVariables, expression.Symbol())
			if v, ok := b.constants[name]; valid && ok {
				return known(value.Constant(v))
			}
		}
	case Integer:
		return known(value.Constant(node.Value))
	case String:
		return known(value.String(expression.Symbol()))
	case Unary:
		return evalUnary(expression.Symbol(), b.evaluate(expression.Child(node.Left)))
	case Binary:
		return b.evalBinary(expression.Symbol(), expression.Child(node.Left), expression.Child(node.Right))
	case Conditional:
		condition := b.evaluate(expression.Child(node.Left))
		if condition.State != ConstantKnown {
			return condition
		}
		if condition.Value.Kind != value.Integer || !condition.Value.Constant() {
			return unknown()
		}
		if condition.Value.Min != 0 {
			return b.evaluate(expression.Child(node.Right))
		}
		return b.evaluate(expression.Child(node.Third))
	}
	return unknown()
}

func evalUnary(operator string, operand ConstantResult) ConstantResult {
	if operand.State != ConstantKnown {
		return operand
	}
	result := value.Unary(operator, operand.Value)
	if !result.Tracked() {
		return unknown()
	}
	return known(result)
}

func (b bindings) evalBinary(operator string, leftRef, rightRef Ref) ConstantResult {
	if contracts.BinaryFor(operator).DivisorFirst {
		right := b.evaluate(rightRef)
		if right.State == ConstantFault || b.resolve != nil && right.State != ConstantKnown {
			return right
		}
		if right.State == ConstantKnown && right.Value == value.Constant(0) {
			return fault(true)
		}
		left := b.evaluate(leftRef)
		return binaryResult(operator, left, right)
	}
	left := b.evaluate(leftRef)
	if left.State != ConstantKnown {
		return left
	}
	if short, ok := ShortCircuit(operator, left.Value); ok {
		return known(short)
	}
	right := b.evaluate(rightRef)
	return binaryResult(operator, left, right)
}

func binaryResult(operator string, left, right ConstantResult) ConstantResult {
	if operator == "/" || operator == "%" {
		if right.State == ConstantFault {
			return right
		}
		if right.State == ConstantKnown && right.Value == value.Constant(0) && left.Value.Kind != value.StringKind {
			return fault(true)
		}
	}
	if left.State != ConstantKnown {
		return left
	}
	if right.State != ConstantKnown {
		return right
	}
	if operator == "/" || operator == "%" {
		if left.Value.Kind != value.IntegerValue || right.Value.Kind != value.IntegerValue {
			return unknown()
		}
		if right.Value.Constant() && right.Value.Min == 0 {
			return fault(true)
		}
		if left.Value == value.Constant(value.MinInt()) && right.Value == value.Constant(-1) {
			return fault(false)
		}
		if right.Value.Min <= 0 && right.Value.Max >= 0 ||
			left.Value.Min == value.MinInt() && right.Value.Min <= -1 && right.Value.Max >= -1 {
			return unknown()
		}
	}
	result := value.Binary(operator, left.Value, right.Value)
	if !result.Tracked() {
		return unknown()
	}
	return known(result)
}

func ShortCircuit(operator string, left value.Value) (value.Value, bool) {
	if !left.Known() {
		return value.Unknown(), false
	}
	result, ok := contracts.BinaryFor(operator).ShortCircuit(left.Min <= 0 && left.Max >= 0, left.Min < 0 || left.Max > 0)
	if !ok {
		return value.Unknown(), false
	}
	return value.Constant(result), true
}
