package runtimelex

import (
	"strings"
	"unicode/utf8"
)

type Precedence uint8

const (
	NotBinary Precedence = iota
	Logical
	Bitwise
	Equality
	Relational
	Shift
	Additive
	Multiplicative
)

func BinaryPrecedence(op string) Precedence {
	switch op {
	case "&&", "||", "^^", "!&", "!|":
		return Logical
	case "&", "|", "^":
		return Bitwise
	case "==", "!=":
		return Equality
	case "<", "<=", ">", ">=":
		return Relational
	case "<<", ">>":
		return Shift
	case "+", "-":
		return Additive
	case "*", "/", "%":
		return Multiplicative
	}
	return NotBinary
}

func ExpressionPair(pair string) bool {
	return pair == "++" || pair == "--" || len(pair) == 2 && BinaryPrecedence(pair) != NotBinary
}

// CASE IS also accepts a single equals sign. Keep the longest token for validation.
func CaseOperator(text string) string {
	if len(text) >= 2 && BinaryPrecedence(text[:2]) != NotBinary {
		return text[:2]
	}
	if text != "" && (text[0] == '=' || BinaryPrecedence(text[:1]) != NotBinary) {
		return text[:1]
	}
	return ""
}

// CaseRangeAt checks the token boundaries of an unquoted, top-level TO.
func CaseRangeAt(source string, at int, fullSpace bool) bool {
	if at <= 0 || at+2 >= len(source) || !strings.EqualFold(source[at:at+2], "TO") {
		return false
	}
	space := " \t"
	if fullSpace {
		space += "　"
	}
	before, _ := utf8.DecodeLastRuneInString(source[:at])
	after, _ := utf8.DecodeRuneInString(source[at+2:])
	left := strings.TrimRight(source[:at], space)
	if left == "" || !strings.ContainsRune(space+"(\"+-!~", after) &&
		!strings.HasPrefix(source[at+2:], `@"`) && !strings.HasPrefix(source[at+2:], `\@`) {
		return false
	}
	if strings.HasSuffix(left, "++") || strings.HasSuffix(left, "--") || strings.HasSuffix(left, `\@`) {
		return true
	}
	return (strings.ContainsRune(space, before) || before == ')' || before == ']' || before == '"') &&
		!strings.ContainsRune("+-*/%!=<>&|^~?:#", rune(left[len(left)-1]))
}
