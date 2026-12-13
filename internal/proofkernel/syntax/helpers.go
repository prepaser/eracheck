package syntax

import (
	"strings"
	"unicode/utf8"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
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

func SplitTopLevel(source string) ([]string, bool) {
	parts := make([]string, 0, 4)
	start := 0
	state := topLevelSplitState{}
	for index, character := range source {
		separator, valid := state.consume(character)
		if !valid {
			return nil, false
		}
		if separator {
			parts = append(parts, source[start:index])
			start = index + 1
		}
	}
	if !state.complete() {
		return nil, false
	}
	return append(parts, source[start:]), true
}

// SplitSourceTopLevel preserves the permissive source-expression splitter
// used by runtime preservation. Unbalanced quotes and delimiters remain in the
// returned part so a later verifier can reject the malformed expression.
func SplitSourceTopLevel(source string, separator byte) []string {
	var result []string
	start, depth := 0, 0
	quoted, escaped := false, false
	for index := 0; index < len(source); index++ {
		character := source[index]
		if quoted {
			quoted, escaped = quotedState(rune(character), escaped)
			continue
		}
		depth, quoted = nestingState(rune(character), depth)
		if character == separator && depth == 0 {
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
	depth           int
	quoted, escaped bool
}

func (state *topLevelSplitState) topLevel(character byte) bool {
	if state.quoted {
		state.consumeQuoted(rune(character))
		return false
	}
	switch character {
	case '"':
		state.quoted = true
	case '(', '[', '{':
		state.depth++
	case ')', ']', '}':
		if state.depth > 0 {
			state.depth--
		}
	default:
		return state.depth == 0
	}
	return false
}

func (state *topLevelSplitState) consume(character rune) (bool, bool) {
	if state.quoted {
		state.consumeQuoted(character)
		return false, true
	}
	switch character {
	case '"':
		state.quoted = true
	case '(', '[', '{':
		state.depth++
	case ')', ']', '}':
		state.depth--
		if state.depth < 0 {
			return false, false
		}
	}
	return character == ',' && state.depth == 0, true
}

func (state *topLevelSplitState) consumeQuoted(character rune) {
	if state.escaped {
		state.escaped = false
		return
	}
	if character == '\\' {
		state.escaped = true
		return
	}
	if character == '"' {
		state.quoted = false
	}
}

func (state topLevelSplitState) complete() bool { return !state.quoted && state.depth == 0 }

func TopLevelEqual(source string) int {
	state := topLevelSplitState{}
	for index, character := range source {
		if state.quoted {
			state.consumeQuoted(character)
			continue
		}
		state.consume(character)
		if character == '=' && state.depth == 0 &&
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
	source = TrimSpace(source, syntax)
	var scan topLevelSplitState
	for index := 0; index < len(source); index++ {
		topLevel := scan.topLevel(source[index])
		if source[index] != '=' || !topLevel {
			continue
		}
		start := assignmentStart(source, index)
		if start < 0 {
			continue
		}
		return TrimSpace(source[:start], syntax), TrimSpace(source[index+1:], syntax), source[start : index+1], true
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

func assignmentStart(source string, at int) int {
	if at+1 < len(source) && source[at+1] == '=' || at > 0 && source[at-1] == '=' {
		return -1
	}
	if at == 0 {
		return at
	}
	previous := source[at-1]
	if strings.ContainsRune("+-*/%&|^'", rune(previous)) {
		return at - 1
	}
	if at >= 2 && (previous == '<' || previous == '>') && source[at-2] == previous {
		return at - 2
	}
	if strings.ContainsRune("!<>", rune(previous)) {
		return -1
	}
	return at
}

func SplitRange(source string) (string, string, bool) {
	depth, quoted, escaped := 0, false, false
	for index := 0; index < len(source); {
		character, size := utf8.DecodeRuneInString(source[index:])
		if quoted {
			quoted, escaped = quotedState(character, escaped)
			index += size
			continue
		}
		depth, quoted = nestingState(character, depth)
		if depth == 0 && index+2 <= len(source) && strings.EqualFold(source[index:index+2], "TO") &&
			(index == 0 || rangeSpace(rune(source[index-1]))) &&
			(index+2 == len(source) || rangeSpace(rune(source[index+2]))) {
			left, right := strings.TrimSpace(source[:index]), strings.TrimSpace(source[index+2:])
			return left, right, left != "" && right != ""
		}
		index += size
	}
	return source, "", false
}

func rangeSpace(character rune) bool {
	return character == ' ' || character == '\t' || character == '\u3000'
}

func Comparison(source string) (string, string) {
	for _, operator := range []string{"==", "!=", "<>", "<=", ">=", "<", ">", "="} {
		if strings.HasPrefix(source, operator) {
			return operator, strings.TrimSpace(source[len(operator):])
		}
	}
	return "", ""
}

func FormName(source string, syntax policy.SyntaxPolicy) string {
	depth, percent, quoted, escaped := 0, false, false, false
	for index, character := range source {
		if quoted {
			quoted, escaped = quotedState(character, escaped)
			continue
		}
		depth, percent, quoted = formState(character, depth, percent)
		if !percent && depth == 0 && (character == '(' || character == ',' || SyntaxSpace(character, syntax)) {
			return TrimSpace(source[:index], syntax)
		}
	}
	return TrimSpace(source, syntax)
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

func quotedState(character rune, escaped bool) (bool, bool) {
	if escaped {
		return true, false
	}
	if character == '\\' {
		return true, true
	}
	return character != '"', false
}

func nestingState(character rune, depth int) (int, bool) {
	if character == '"' {
		return depth, true
	}
	if character == '(' {
		return depth + 1, false
	}
	if character == ')' && depth > 0 {
		return depth - 1, false
	}
	return depth, false
}

func formState(character rune, depth int, percent bool) (int, bool, bool) {
	if character == '"' {
		return depth, percent, true
	}
	if character == '%' && depth == 0 {
		return depth, !percent, false
	}
	if percent {
		return depth, percent, false
	}
	if character == '{' {
		return depth + 1, percent, false
	}
	if character == '}' && depth > 0 {
		return depth - 1, percent, false
	}
	return depth, percent, false
}
