package ir

import (
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

func HasCall(arena ExprReader, id ExprID, target string) bool {
	if arena == nil || !arena.Valid(id) {
		return false
	}
	target = strings.ToUpper(model.TrimSyntaxSpace(target, model.DefaultSyntaxPolicy()))
	node := arena.Node(id)
	if node.Kind == ExprCall && strings.ToUpper(model.TrimSyntaxSpace(arena.Symbol(node.Symbol()), model.DefaultSyntaxPolicy())) == target {
		return true
	}
	switch node.Kind {
	case ExprUnary:
		return HasCall(arena, node.Left, target)
	case ExprBinary:
		return HasCall(arena, node.Left, target) || HasCall(arena, node.Right, target)
	case ExprConditional:
		return HasCall(arena, node.Left, target) || HasCall(arena, node.Right, target) || HasCall(arena, node.Third, target)
	case ExprCall, ExprArray:
		for index := range int(node.Count) {
			if HasCall(arena, arena.ArgAt(int(node.Left)+index), target) {
				return true
			}
		}
	}
	return false
}
