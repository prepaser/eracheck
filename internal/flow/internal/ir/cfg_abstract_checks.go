package ir

import (
	"github.com/prepaser/eracheck/internal/model"
)

func VisitExpressionArrays(arena *Arena, id model.ExprID, visit func(model.ExprNode)) {
	if arena == nil || !arena.Contains(id) {
		return
	}
	node := arena.NodeAt(id)
	switch node.Kind {
	case model.ExprUnary:
		VisitExpressionArrays(arena, node.Left, visit)
	case model.ExprBinary:
		VisitExpressionArrays(arena, node.Left, visit)
		VisitExpressionArrays(arena, node.Right, visit)
	case model.ExprConditional:
		VisitExpressionArrays(arena, node.Left, visit)
		VisitExpressionArrays(arena, node.Right, visit)
		VisitExpressionArrays(arena, node.Third, visit)
	case model.ExprCall, model.ExprArray:
		if node.Kind == model.ExprArray {
			visit(node)
		}
		for i := range int(node.Count) {
			VisitExpressionArrays(arena, arena.ArgumentAt(int(node.Left)+i), visit)
		}
	}
}
