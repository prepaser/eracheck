package model

import (
	"strings"

	"github.com/prepaser/eracheck/internal/runtimelex"
)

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
	return expressionLexicalIssues(source, policy, false, false)
}

func PrintValueExpressionLexicalIssues(source string, policy SyntaxPolicy) (bool, bool) {
	return expressionLexicalIssues(source, policy, false, true)
}

func InvalidAssignmentExpression(source string, policy SyntaxPolicy) bool {
	invalid, adjacent := expressionLexicalIssues(source, policy, true, false)
	if invalid || adjacent {
		return invalid
	}
	parts := NewTopLevelCursor(source)
	for {
		part, _, _, ok := parts.Next()
		if !ok {
			return false
		}
		if TrimSyntaxSpace(part, policy) == "" {
			continue
		}
		store := NewExprStore()
		parser := compactExpressionParser{
			store: &store, tokens: NewExpressionTokenCursorWithPolicy(part, policy),
			baseNodes: store.NodeCount(), allowOmitted: true,
		}
		_, parsed := parser.conditional()
		if parser.invalidOperand {
			return true
		}
		if next, exists := parser.tokens.Peek(); parsed && exists && next == "(" {
			return true
		}
	}
}

func expressionLexicalIssues(source string, policy SyntaxPolicy, assignment, printValue bool) (bool, bool) {
	cursor := NewExpressionTokenCursorWithPolicy(source, policy)
	if printValue {
		cursor = NewPrintValueTokenCursorWithPolicy(source, policy)
	}
	expecting, prefix := true, false
	last := ""
	conditional := 0
	var outerConditions []int
	for {
		token, ok := cursor.Pop()
		if !ok {
			if conditional > 0 || expecting && (runtimelex.BinaryPrecedence(last) != runtimelex.NotBinary || last == "?" || last == "#") {
				return true, false
			}
			return false, false
		}
		last = token
		if printValue && strings.HasPrefix(token, "'") && !expecting {
			return true, false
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
		case "?":
			if assignment && conditional > 0 {
				return true, false
			}
			conditional++
			expecting, prefix = true, false
		case "#":
			if conditional > 0 {
				conditional--
			} else if assignment {
				return true, false
			}
			expecting, prefix = true, false
		case "(":
			if assignment {
				outerConditions = append(outerConditions, conditional)
				conditional = 0
			}
			expecting, prefix = true, false
		case ",", ":":
			if assignment && token == "," && conditional > 0 {
				return true, false
			}
			expecting, prefix = true, false
		case ")":
			if assignment && len(outerConditions) > 0 {
				if conditional > 0 {
					return true, false
				}
				conditional = outerConditions[len(outerConditions)-1]
				outerConditions = outerConditions[:len(outerConditions)-1]
			}
			expecting, prefix = false, false
		default:
			if runtimelex.BinaryPrecedence(token) != runtimelex.NotBinary {
				if expecting {
					return true, false
				}
				expecting, prefix = true, false
			} else {
				if assignment && !expecting {
					return true, false
				}
				expecting, prefix = false, false
			}
		}
	}
}
