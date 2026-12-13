package model

import "strings"

func HasInvalidNegatedPostfix(source string, policy SyntaxPolicy) bool {
	if !strings.Contains(source, "!") || !strings.Contains(source, "++") && !strings.Contains(source, "--") {
		return false
	}
	store := NewExprStore()
	parser := compactExpressionParser{
		store: &store, tokens: NewExpressionTokenCursorWithPolicy(source, policy),
		baseNodes: store.NodeCount(), allowOmitted: true,
	}
	parser.conditional()
	return parser.invalidNegatedPostfix
}

func HasAdjacentUnaryOperators(source string, policy SyntaxPolicy) bool {
	_, adjacent := ExpressionLexicalIssues(source, policy)
	return adjacent
}

func ExpressionLexicalIssues(source string, policy SyntaxPolicy) (bool, bool) {
	cursor := NewExpressionTokenCursorWithPolicy(source, policy)
	expecting, prefix := true, false
	for {
		token, ok := cursor.Pop()
		if !ok {
			return false, false
		}
		if token == "\x00" {
			return true, false
		}
		switch token {
		case "++", "--", "!", "~", "+", "-":
			if expecting {
				if prefix {
					return false, true
				}
				prefix = true
			} else if token == "+" || token == "-" {
				expecting, prefix = true, false
			} else {
				prefix = false
			}
		case "(", ",", ":", "?", "#", "*", "/", "%", "==", "!=", "<>", "<", "<=", ">", ">=", "<<", ">>", "&", "|", "^", "&&", "||", "^^", "!&", "!|":
			expecting, prefix = true, false
		default:
			expecting, prefix = false, false
		}
	}
}
