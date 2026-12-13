package model

import (
	"strings"
	"unicode/utf8"
)

// SplitCaseRange recognizes one top-level CASE range separator. Quoted text
// is kept as one field, so a literal such as "A TO B" cannot become a range.
func SplitCaseRange(source string) (left, right string, ok bool) {
	return SplitCaseRangeWithPolicy(source, DefaultSyntaxPolicy())
}

// SplitCaseRangeWithPolicy applies runtime whitespace rules while finding the separator.
func SplitCaseRangeWithPolicy(source string, policy SyntaxPolicy) (left, right string, ok bool) {
	toStart, toEnd, count := -1, -1, 0
	depth := 0
	cursor := NewSyntaxCursorWithPolicy(source, policy)
	for {
		token, found := cursor.Next()
		if !found {
			break
		}
		if token.Kind == TokenPunct {
			switch token.Text {
			case "(", "[", "{":
				depth++
			case ")", "]", "}":
				if depth > 0 {
					depth--
				}
			}
			continue
		}
		if depth == 0 && token.Kind == TokenWord && strings.EqualFold(token.Text, "TO") &&
			caseRangeSeparatorBoundary(source, token, policy) {
			toStart, toEnd, count = token.Byte, token.Byte+token.Width, count+1
		}
	}
	if count != 1 {
		return "", "", false
	}
	left, right = TrimSyntaxSpace(source[:toStart], policy), TrimSyntaxSpace(source[toEnd:], policy)
	return left, right, left != "" && right != ""
}

func caseRangeSeparatorBoundary(source string, token SyntaxToken, policy SyntaxPolicy) bool {
	if token.Byte == 0 || token.Byte+token.Width >= len(source) {
		return false
	}
	before, _ := utf8.DecodeLastRuneInString(source[:token.Byte])
	after, _ := utf8.DecodeRuneInString(source[token.Byte+token.Width:])
	return isSyntaxSpace(before, policy) && isSyntaxSpace(after, policy)
}
