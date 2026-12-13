package ir

import (
	model "github.com/prepaser/eracheck/internal/model"

	"strings"
)

func ClosedReturnExpressionID(arena *Arena, id model.ExprID) bool {
	if arena == nil || !arena.Contains(id) {
		return false
	}
	node := arena.NodeAt(id)
	switch node.Kind {
	case model.ExprInteger, model.ExprString:
		return true
	case model.ExprUnary:
		return ClosedReturnExpressionID(arena, node.Left)
	case model.ExprBinary:
		return ClosedReturnExpressionID(arena, node.Left) &&
			ClosedReturnExpressionID(arena, node.Right)
	case model.ExprConditional:
		return ClosedReturnExpressionID(arena, node.Left) &&
			ClosedReturnExpressionID(arena, node.Right) &&
			ClosedReturnExpressionID(arena, node.Third)
	case model.ExprCall:
		for i := range int(node.Count) {
			if !ClosedReturnExpressionID(arena, arena.ArgumentAt(int(node.Left)+i)) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func ReturnSummaryControlFlow(command string) bool {
	if IsPartialCommand(command) || strings.HasPrefix(command, "PP") {
		return true
	}
	switch command {
	case "RETURN", "RETURNFORM", "GOTO", "GOTOFORM", "TRYGOTO", "TRYGOTOFORM", "TRYCGOTO", "TRYCGOTOFORM",
		"JUMP", "JUMPFORM", "TRYJUMP", "TRYJUMPFORM", "TRYCJUMP", "TRYCJUMPFORM", "RESTART", "BREAK", "CONTINUE",
		"THROW", "QUIT", "FORCE_QUIT", "QUIT_AND_RESTART", "FORCE_QUIT_AND_RESTART", "LOADDATA", "BEGIN", "FORCE_BEGIN":
		return true
	}
	return false
}
