package syntax

import (
	"strings"
	"unicode/utf8"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/runtimelex"
)

func CallNamesRaw(source string, syntax policy.SyntaxPolicy) []string {
	cursor := newTokenCursor(source, syntax)
	var names []string
	for {
		token, ok := cursor.pop()
		if !ok {
			return names
		}
		if token == "" || strings.ContainsRune(expressionPunctuation, rune(token[0])) {
			continue
		}
		if next, ok := cursor.peek(); ok && next == "(" {
			names = append(names, token)
		}
	}
}

func CallNames(source string, names policy.NamePolicy, syntax policy.SyntaxPolicy) []string {
	raw := CallNamesRaw(source, syntax)
	result := make([]string, 0, len(raw))
	for _, name := range raw {
		if normalized, ok := names.Normalize(policy.NameFunctions, name); ok {
			result = append(result, normalized)
		}
	}
	return result
}

func ForHeader(source string, syntax policy.SyntaxPolicy) ([4]string, bool) {
	var result [4]string
	source = TrimSpace(source, syntax)
	if len(source) < 3 || !strings.EqualFold(source[:3], "FOR") ||
		len(source) > 3 && !SyntaxSpaceAt(source, 3, syntax) {
		return result, false
	}
	parts, ok := SplitTopLevel(TrimSpace(source[3:], syntax))
	if !ok || len(parts) < 3 || len(parts) > 4 {
		return result, false
	}
	for index, part := range parts {
		result[index] = TrimSpace(part, syntax)
		if result[index] == "" {
			return [4]string{}, false
		}
	}
	if len(parts) == 3 {
		result[3] = "1"
	}
	return result, true
}

func IsNext(source string, syntax policy.SyntaxPolicy) bool {
	return strings.EqualFold(TrimSpace(source, syntax), "NEXT")
}

// WholeCall returns the original call head and the source between its outer parentheses.
func WholeCall(source string, syntax policy.SyntaxPolicy) (string, string, bool) {
	source = TrimSpace(source, syntax)
	open := strings.IndexByte(source, '(')
	if open <= 0 {
		return "", "", false
	}
	head := TrimSpace(source[:open], syntax)
	if !validCallHead(head) {
		return "", "", false
	}
	var state topLevelSplitState
	var expected []byte
	for i := open; i < len(source); i++ {
		start, quoted := i, state.quote.InQuote()
		_, ok := state.consume(source, &i)
		if !ok {
			return "", "", false
		}
		if !quoted && i == start {
			switch source[i] {
			case '(':
				expected = append(expected, ')')
			case '[':
				expected = append(expected, ']')
			case '{':
				expected = append(expected, '}')
			case ')', ']', '}':
				if len(expected) == 0 || expected[len(expected)-1] != source[i] {
					return "", "", false
				}
				expected = expected[:len(expected)-1]
			}
		}
		if state.complete() {
			if i != len(source)-1 {
				return "", "", false
			}
			return head, source[open+1 : i], true
		}
	}
	return "", "", false
}

func validCallHead(head string) bool {
	return head != "" && (head[0] < '0' || head[0] > '9') && !strings.ContainsAny(head, "+-*/%=!<>&|^~ \u3000\t\"(){}[],.:\\@$#?;'")
}

func SplitTopLevel(source string) ([]string, bool) {
	parts := make([]string, 0, 4)
	start := 0
	var state topLevelSplitState
	for index := 0; index < len(source); index++ {
		top, valid := state.consume(source, &index)
		if !valid {
			return nil, false
		}
		if top && source[index] == ',' {
			parts = append(parts, source[start:index])
			start = index + 1
		}
	}
	if !state.complete() {
		return nil, false
	}
	return append(parts, source[start:]), true
}

// SplitSourceTopLevel keeps malformed tails for independent validation.
func SplitSourceTopLevel(source string, separator byte) []string {
	var result []string
	start := 0
	var state topLevelSplitState
	for index := 0; index < len(source); index++ {
		top, valid := state.consume(source, &index)
		if !valid && source[index] == '\\' {
			break
		}
		if top && source[index] == separator {
			result = append(result, source[start:index])
			start = index + 1
		}
	}
	if start < len(source) {
		result = append(result, source[start:])
	}
	return result
}

type topLevelSplitState struct {
	depth int
	quote runtimelex.QuoteState
}

// consume returns whether the current byte is outside nested syntax and if the
// closing delimiters encountered so far are balanced.
func (state *topLevelSplitState) consume(source string, index *int) (bool, bool) {
	if state.quote.InQuote() {
		state.quote.Consume(source, index)
		return false, true
	}
	switch source[*index] {
	case '\\':
		if *index+1 < len(source) && source[*index+1] == '@' {
			end, ok := runtimelex.FormattedConditionalEnd(source, *index, validSplitCondition)
			if !ok {
				return false, false
			}
			*index = end - 1
			return false, true
		}
		return state.depth == 0, true
	case '"':
		state.quote.Open(source, *index)
		return false, true
	case '(', '[', '{':
		state.depth++
		return false, true
	case ')', ']', '}':
		if state.depth == 0 {
			return false, false
		}
		state.depth--
		return false, true
	default:
		return state.depth == 0, true
	}
}

func validSplitCondition(source string) bool {
	_, ok := ParseExecution(NewArena(), source, policy.DefaultNamePolicy(), policy.DefaultSyntaxPolicy())
	return ok
}

func (state topLevelSplitState) complete() bool { return !state.quote.InQuote() && state.depth == 0 }

func TopLevelEqual(source string) int {
	var state topLevelSplitState
	for index := 0; index < len(source); index++ {
		top, valid := state.consume(source, &index)
		if !valid {
			return -1
		}
		if top && source[index] == '=' &&
			(index == 0 || source[index-1] != '=') &&
			(index+1 == len(source) || source[index+1] != '=') {
			return index
		}
	}
	return -1
}

// AssignmentParts splits one source assignment without interpreting its
// operands. It recognizes compound assignments and prefix/postfix increments
// while ignoring operators nested in calls, arrays, braces, and strings.
func AssignmentParts(source string, syntax policy.SyntaxPolicy) (left, right, operator string, ok bool) {
	return assignmentParts(source, syntax, false)
}

func StatementAssignmentParts(source string, syntax policy.SyntaxPolicy) (left, right, operator string, ok bool) {
	return assignmentParts(source, syntax, true)
}

func assignmentParts(source string, syntax policy.SyntaxPolicy, statement bool) (left, right, operator string, ok bool) {
	source = TrimSpace(source, syntax)
	var scan topLevelSplitState
	for index := 0; index < len(source); index++ {
		topLevel, valid := scan.consume(source, &index)
		if !valid {
			return "", "", "", false
		}
		if source[index] != '=' || !topLevel {
			continue
		}
		if statement && runtimelex.CompatibilityEqual(source, index) {
			left := TrimSpace(source[:index], syntax)
			if ref, valid := ParseExecution(NewArena(), left, policy.DefaultNamePolicy(), syntax); valid && (ref.Kind() == Identifier || ref.Kind() == Array) {
				return left, TrimSpace(source[index+2:], syntax), "=", true
			}
		}
		start := runtimelex.AssignmentStart(source, index)
		if start < 0 {
			continue
		}
		left := TrimSpace(source[:start], syntax)
		if start == index && strings.HasSuffix(left, "'") {
			return "", "", "", false
		}
		return left, TrimSpace(source[index+1:], syntax), source[start : index+1], true
	}
	for _, candidate := range []string{"++", "--"} {
		if strings.HasPrefix(source, candidate) {
			left = TrimSpace(source[len(candidate):], syntax)
			if left != "" {
				return left, "", candidate, true
			}
		}
		if strings.HasSuffix(source, candidate) {
			left = TrimSpace(source[:len(source)-len(candidate)], syntax)
			if left != "" {
				return left, "", candidate, true
			}
		}
	}
	return "", "", "", false
}

func AssignmentWritesName(source, name string, names policy.NamePolicy, syntax policy.SyntaxPolicy) bool {
	left, _, _, ok := StatementAssignmentParts(source, syntax)
	if !ok {
		return false
	}
	base, _, _ := strings.Cut(left, ":")
	name, _, _ = strings.Cut(name, ":")
	return names.Equal(policy.NameVariables, TrimSpace(base, syntax), TrimSpace(name, syntax))
}

func SplitRange(source string) (string, string, bool) {
	var state topLevelSplitState
	for index := 0; index < len(source); index++ {
		top, valid := state.consume(source, &index)
		if !valid {
			return source, "", false
		}
		if !top || index+2 > len(source) || !strings.EqualFold(source[index:index+2], "TO") {
			continue
		}
		before, _ := utf8.DecodeLastRuneInString(source[:index])
		after, _ := utf8.DecodeRuneInString(source[index+2:])
		if (index == 0 || rangeSpace(before)) && (index+2 == len(source) || rangeSpace(after)) {
			left, right := strings.TrimSpace(source[:index]), strings.TrimSpace(source[index+2:])
			return left, right, left != "" && right != ""
		}
	}
	return source, "", false
}

func rangeSpace(character rune) bool {
	return character == ' ' || character == '\t' || character == '\u3000'
}

func Comparison(source string) (string, string) {
	op := runtimelex.CaseOperator(source)
	switch runtimelex.BinaryPrecedence(op) {
	case runtimelex.Relational, runtimelex.Equality:
	default:
		if op != "=" {
			return "", ""
		}
	}
	return op, strings.TrimSpace(source[len(op):])
}

func FormName(source string, syntax policy.SyntaxPolicy) string {
	_, end, ok := runtimelex.ParseFormTarget(source)
	if !ok {
		return ""
	}
	return TrimSpace(source[:end], syntax)
}

func FormDelimiter(source string, from int, open, close byte) int {
	if open == '%' {
		for index := from; index < len(source); index++ {
			if source[index] == close {
				return index
			}
		}
		return -1
	}
	depth := 1
	for index := from; index < len(source); index++ {
		switch source[index] {
		case open:
			depth++
		case close:
			depth--
			if depth == 0 {
				return index
			}
		}
	}
	return -1
}
