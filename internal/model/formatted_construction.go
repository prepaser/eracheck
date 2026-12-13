package model

import "strings"

const maxFormattedConstructionDepth = 64

type FormattedExpressionRole uint8

const (
	FormattedValue FormattedExpressionRole = iota
	FormattedWidth
	FormattedCondition
	FormattedStringValue
)

// WalkFormattedStringExpressions visits construction-time expressions inside formatted string tokens, including both conditional branches. Each callback receives a possibly marker-normalized source slice and must not recursively walk it again.
func WalkFormattedStringExpressions(source string, policy SyntaxPolicy, visit func(string)) {
	if visit != nil {
		walkFormattedStringExpressions(source, policy, func(s string, _ FormattedExpressionRole) { visit(s) }, 0)
	}
}

func WalkFormattedStringTypedExpressions(source string, policy SyntaxPolicy, visit func(string, FormattedExpressionRole)) {
	if visit != nil {
		walkFormattedStringExpressions(source, policy, visit, 0)
	}
}

// WalkFormattedBodyExpressions visits construction-time expressions in a known formatted body, including both conditional branches. It does not establish runtime reachability.
func WalkFormattedBodyExpressions(source string, policy SyntaxPolicy, visit func(string)) {
	if visit != nil {
		source, _, _ = NormalizeSourceMarkers(source, policy)
		walkFormattedBodyExpressions(source, policy, func(s string, _ FormattedExpressionRole) { visit(s) }, 0, true)
	}
}

// WalkFormattedBodyDirectExpressions leaves nested formatted tokens to the callback's AST traversal.
func WalkFormattedBodyDirectExpressions(source string, policy SyntaxPolicy, visit func(string, FormattedExpressionRole)) {
	if visit != nil {
		source, _, _ = NormalizeSourceMarkers(source, policy)
		walkFormattedBodyExpressions(source, policy, visit, 0, false)
	}
}

func walkFormattedStringExpressions(source string, policy SyntaxPolicy, visit func(string, FormattedExpressionRole), depth int) {
	if depth >= maxFormattedConstructionDepth || !strings.Contains(source, `@"`) && !strings.Contains(source, `\@`) {
		return
	}
	cursor := NewExpressionTokenCursorWithPolicy(source, policy)
	for {
		token, ok := cursor.Pop()
		if !ok || token == "\x00" {
			return
		}
		if body, ok := formattedTokenBody(token); ok {
			walkFormattedBodyExpressions(body, policy, visit, depth+1, true)
		}
	}
}

func walkFormattedBodyExpressions(source string, policy SyntaxPolicy, visit func(string, FormattedExpressionRole), depth int, nested bool) {
	if depth >= maxFormattedConstructionDepth {
		return
	}
	emit := func(expression string, limit int, first FormattedExpressionRole) {
		parts := NewTopLevelCursor(expression)
		for i := range limit {
			part, _, _, ok := parts.Next()
			if !ok {
				break
			}
			if TrimSyntaxSpace(part, policy) == "" {
				continue
			}
			role := first
			if i == 1 {
				role = FormattedWidth
			}
			visit(part, role)
			if nested {
				walkFormattedStringExpressions(part, policy, visit, depth+1)
			}
		}
	}
	for i := 0; i < len(source); {
		switch source[i] {
		case '\\':
			end := formattedEscapeEndWithPolicy(source, i, policy)
			if end < 0 || end >= len(source) {
				return
			}
			if i+1 < len(source) && source[i+1] == '@' {
				contentEnd := end
				if end > i && source[end] == '@' && source[end-1] == '\\' {
					contentEnd--
				}
				if contentEnd < i+2 {
					return
				}
				body := source[i+2 : contentEnd]
				if question := formattedConditionalDelimiter(body, '?'); question >= 0 {
					emit(body[:question], 1, FormattedCondition)
					walkFormattedBodyExpressions(body[question+1:], policy, visit, depth+1, nested)
				}
			}
			i = end + 1
		case '{', '%':
			end := -1
			if source[i] == '{' {
				end = formattedBraceEnd(source, i)
			} else {
				end = formattedInterpolationEnd(source, i)
			}
			if end < 0 {
				return
			}
			role := FormattedValue
			if source[i] == '%' {
				role = FormattedStringValue
			}
			emit(source[i+1:end], 2, role)
			i = end + 1
		default:
			i++
		}
	}
}
