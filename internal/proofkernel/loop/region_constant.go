package loop

import (
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	val "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func regionConstant(expression syntax.Ref) (val.Value, bool) {
	if syntax.ExpressionCallCount(expression) != 0 {
		return val.Unknown(), false
	}
	return evalRegionConstant(expression)
}

func evalRegionConstant(expression syntax.Ref) (val.Value, bool) {
	if !expression.Valid() {
		return val.Unknown(), false
	}
	n := expression.Node()
	op := expression.Symbol()
	var result val.Value
	switch n.Kind {
	case syntax.Integer:
		return val.Constant(n.Value), true
	case syntax.String:
		return val.String(op), true
	case syntax.Unary:
		operand, ok := evalRegionConstant(expression.Child(n.Left))
		if !ok {
			return val.Unknown(), false
		}
		result = val.Unary(op, operand)
	case syntax.Binary:
		left, ok := evalRegionConstant(expression.Child(n.Left))
		if !ok {
			return val.Unknown(), false
		}
		right, ok := evalRegionConstant(expression.Child(n.Right))
		if !ok {
			return val.Unknown(), false
		}
		result = val.Binary(op, left, right)
	case syntax.Conditional:
		condition, ok := evalRegionConstant(expression.Child(n.Left))
		if !ok || !condition.Constant() {
			return val.Unknown(), false
		}
		left, leftOK := evalRegionConstant(expression.Child(n.Right))
		right, rightOK := evalRegionConstant(expression.Child(n.Third))
		if !leftOK || !rightOK || left.Kind != right.Kind {
			return val.Unknown(), false
		}
		if condition.Min != 0 {
			return left, true
		}
		return right, true
	default:
		return val.Unknown(), false
	}
	return result, result.Constant() || result.Kind == val.StringValue
}
