package ir

import (
	model "github.com/prepaser/eracheck/internal/model"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func SameExpressionNode(leftArena *Arena, left model.ExprID, rightArena *Arena, right model.ExprID, policies ...pkpolicy.NamePolicy) bool {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	if leftArena == nil || rightArena == nil || left == 0 || right == 0 ||
		!leftArena.Contains(left) || !rightArena.Contains(right) {
		return false
	}
	a, b := leftArena.NodeAt(left), rightArena.NodeAt(right)
	if a.Kind != b.Kind || a.Integer() != b.Integer() ||
		StateName(policy, pkpolicy.NameVariables, leftArena.SymbolValue(a.Symbol())) != StateName(policy, pkpolicy.NameVariables, rightArena.SymbolValue(b.Symbol())) ||
		a.Count != b.Count {
		return false
	}
	switch a.Kind {
	case model.ExprUnary:
		return SameExpressionNode(leftArena, a.Left, rightArena, b.Left, policy)
	case model.ExprBinary:
		return SameExpressionNode(leftArena, a.Left, rightArena, b.Left, policy) &&
			SameExpressionNode(leftArena, a.Right, rightArena, b.Right, policy)
	case model.ExprConditional:
		return SameExpressionNode(leftArena, a.Left, rightArena, b.Left, policy) &&
			SameExpressionNode(leftArena, a.Right, rightArena, b.Right, policy) &&
			SameExpressionNode(leftArena, a.Third, rightArena, b.Third, policy)
	case model.ExprCall, model.ExprArray:
		for i := range int(a.Count) {
			if !SameExpressionNode(
				leftArena, leftArena.ArgumentAt(int(a.Left)+i),
				rightArena, rightArena.ArgumentAt(int(b.Left)+i),
				policy,
			) {
				return false
			}
		}
	}
	return true
}
