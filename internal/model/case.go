package model

import (
	"github.com/prepaser/eracheck/internal/runtimelex"
)

// SplitCaseRange recognizes one top-level CASE range separator. Quoted text
// is kept as one field, so a literal such as "A TO B" cannot become a range.
func SplitCaseRange(source string) (left, right string, ok bool) {
	return SplitCaseRangeWithPolicy(source, DefaultSyntaxPolicy())
}

// SplitCaseRangeWithPolicy applies runtime tokenization while finding the separator.
func SplitCaseRangeWithPolicy(source string, policy SyntaxPolicy) (left, right string, ok bool) {
	separator, depth := -1, 0
	cursor := NewExpressionTokenCursorWithPolicy(source, policy)
	for {
		at := expressionTokenStart(cursor.source, cursor.pos, policy)
		if depth == 0 && runtimelex.CaseRangeAt(cursor.source, at, policy.AllowFullWidthSpace) &&
			(!policy.CaseSensitive || cursor.source[at:at+2] == "TO") {
			if separator >= 0 {
				return "", "", false
			}
			separator = at
			cursor.pos = at + 2
			continue
		}
		token, found := cursor.Pop()
		if !found {
			break
		}
		switch token {
		case "(":
			depth++
		case ")":
			if depth > 0 {
				depth--
			}
		}
	}
	if separator < 0 {
		return "", "", false
	}
	left, right = TrimSyntaxSpace(source[:separator], policy), TrimSyntaxSpace(source[separator+2:], policy)
	return left, right, left != "" && right != ""
}
