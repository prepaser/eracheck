package ir

import (
	"github.com/prepaser/eracheck/internal/model"
)

func CompactExpression(x Expr) (*Arena, model.ExprID) {
	if x == nil {
		return nil, 0
	}
	if compact, ok := x.(compactExpr); ok {
		return compact.arena, compact.id
	}
	arena := NewExprArena()
	return arena, arena.Intern(x)
}
