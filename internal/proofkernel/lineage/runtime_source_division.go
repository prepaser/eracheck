package lineage

import (
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func firstSourceDivisionZero(expression syntax.Ref, values map[string]int, policy NamePolicy) bool {
	if !sourceNumericExpression(expression, values, policy) {
		return false
	}
	return syntax.HasReachedConstantZeroDivision(expression, values, policy)
}

func sourceNumericExpression(expression syntax.Ref, values map[string]int, policy NamePolicy) bool {
	if !expression.Valid() {
		return false
	}
	node := expression.Node()
	switch node.Kind {
	case syntax.Integer:
		return true
	case syntax.Identifier:
		name, known := policy.Normalize(NameVariables, expression.Symbol())
		_, present := values[name]
		return known && present
	case syntax.Unary:
		switch expression.Symbol() {
		case "+", "-", "!", "~":
			return sourceNumericExpression(expression.Child(node.Left), values, policy)
		}
	case syntax.Binary:
		return sourceNumericExpression(expression.Child(node.Left), values, policy) &&
			sourceNumericExpression(expression.Child(node.Right), values, policy)
	case syntax.Conditional:
		return sourceNumericExpression(expression.Child(node.Left), values, policy) &&
			sourceNumericExpression(expression.Child(node.Right), values, policy) &&
			sourceNumericExpression(expression.Child(node.Third), values, policy)
	}
	return false
}
