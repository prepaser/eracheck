package model

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/prepaser/eracheck/internal/runtimelex"
)

type ExpressionTokenCursor struct {
	source         string
	policy         SyntaxPolicy
	pos            int
	token          string
	next           int
	ready          bool
	pendingInvalid bool
	printValue     bool
}

func NewExpressionTokenCursor(source string) ExpressionTokenCursor {
	return NewExpressionTokenCursorWithPolicy(source, DefaultSyntaxPolicy())
}

func NewExpressionTokenCursorWithPolicy(source string, policy SyntaxPolicy) ExpressionTokenCursor {
	source, _, _ = NormalizeSourceMarkers(source, policy)
	return ExpressionTokenCursor{source: source, policy: policy}
}

func NewPrintValueTokenCursorWithPolicy(source string, policy SyntaxPolicy) ExpressionTokenCursor {
	cursor := NewExpressionTokenCursorWithPolicy(source, policy)
	cursor.printValue = true
	return cursor
}

func HasPrintValueLiteral(source string, policy SyntaxPolicy) bool {
	cursor := NewPrintValueTokenCursorWithPolicy(source, policy)
	for {
		token, ok := cursor.Pop()
		if !ok {
			return false
		}
		if strings.HasPrefix(token, "'") {
			return true
		}
	}
}

func (c *ExpressionTokenCursor) Peek() (string, bool) {
	if c.ready {
		return c.token, true
	}
	if c.pendingInvalid {
		c.token, c.ready, c.pendingInvalid = "\x00", true, false
		return c.token, true
	}
	i := expressionTokenStart(c.source, c.pos, c.policy)
	if i >= len(c.source) {
		return "", false
	}
	r, size := utf8.DecodeRuneInString(c.source[i:])
	if r == '\x00' {
		return c.set("\x00", i+size)
	}
	if r == '\u3000' && !c.policy.AllowFullWidthSpace {
		return c.set("\x00", i+size)
	}
	if r == '\\' && strings.HasPrefix(c.source[i:], `\@`) {
		end := formattedConditionalEndWithPolicy(c.source, i, c.policy)
		if end < 0 {
			return c.set("\x00", len(c.source))
		}
		return c.set(c.source[i:end+1], end+1)
	}
	if c.printValue && r == '\'' {
		end := PrintValueRawEnd(c.source, i)
		if end == len(c.source) {
			escapes := 0
			for j := end - 1; j > i && c.source[j] == '\\'; j-- {
				escapes++
			}
			c.pendingInvalid = escapes%2 != 0
		}
		return c.set(c.source[i:end], end)
	}
	if strings.ContainsRune(expressionInvalidPunctuation, r) {
		return c.set("\x00", i+size)
	}
	if r == '@' && i+1 < len(c.source) && c.source[i+1] == '"' {
		end := formattedStringEndWithPolicy(c.source, i, c.policy)
		if end < 0 {
			c.pendingInvalid = true
			return c.set(c.source[i:], len(c.source))
		}
		c.pendingInvalid = false
		end++
		return c.set(c.source[i:end], end)
	}
	if r == '"' {
		end, closed := expressionStringEnd(c.source, i+size)
		c.pendingInvalid = !closed
		return c.set(c.source[i:end], end)
	}
	if strings.ContainsRune(expressionPunctuation, r) {
		end := i + size
		if i+1 < len(c.source) && runtimelex.ExpressionPair(c.source[i:i+2]) {
			end = i + 2
		}
		return c.set(c.source[i:end], end)
	}
	end := expressionWordEnd(c.source, i, c.policy)
	if c.printValue {
		if at := strings.IndexByte(c.source[i:end], '\''); at >= 0 {
			end = i + at
		}
	}
	word := c.source[i:end]
	if expressionTokenContainsControl(word) || !expressionWordValid(word) {
		return c.set("\x00", end)
	}
	return c.set(word, end)
}

const expressionPunctuation = "(),+-*/%!<>=&|?:#^~"

const expressionInvalidPunctuation = ".;'${}[]\\"

func (c *ExpressionTokenCursor) set(token string, next int) (string, bool) {
	c.token, c.next, c.ready = token, next, true
	return token, true
}

func expressionTokenStart(source string, at int, policy SyntaxPolicy) int {
	for at < len(source) {
		r, size := utf8.DecodeRuneInString(source[at:])
		if !IsSyntaxSpaceWithPolicy(r, policy) {
			break
		}
		at += size
	}
	return at
}

func expressionStringEnd(source string, at int) (int, bool) {
	escaped := false
	for at < len(source) {
		r, size := utf8.DecodeRuneInString(source[at:])
		if r == '\x00' {
			break
		}
		at += size
		if escaped {
			escaped = false
			continue
		}
		switch r {
		case '\\':
			escaped = true
		case '"':
			return at, true
		}
	}
	return at, false
}

func expressionWordEnd(source string, start int, policy SyntaxPolicy) int {
	at := start
	for at < len(source) {
		r, size := utf8.DecodeRuneInString(source[at:])
		if r == '\x00' {
			break
		}
		prefix := source[start:at]
		if (r == '+' || r == '-') && numericSignPrefix(prefix, false) {
			at += size
			continue
		}
		if IsSyntaxSpaceWithPolicy(r, policy) || r == '\u3000' && !policy.AllowFullWidthSpace || strings.ContainsRune(expressionPunctuation, r) {
			break
		}
		at += size
	}
	return at
}

func expressionWordValid(word string) bool {
	if word == "" {
		return false
	}
	if word[0] >= '0' && word[0] <= '9' {
		return validNativeNumericToken(word)
	}
	if IsVariableIdentifier(word) {
		return true
	}
	base, owner, ok := strings.Cut(word, "@")
	return ok && base != "" && owner != "" && !strings.Contains(owner, "@") &&
		IsVariableIdentifier(base) && IsFunctionIdentifier(owner)
}

func validNativeNumericToken(token string) bool {
	if token == "" || strings.ContainsRune(token, '_') {
		return false
	}
	base, position := 10, 0
	if len(token) >= 2 && token[0] == '0' {
		switch token[1] {
		case 'x', 'X':
			base, position = 16, 2
		case 'b', 'B':
			base, position = 2, 2
		}
	}
	if position < len(token) && (token[position] == '+' || token[position] == '-') {
		if base != 10 && token[position] == '-' {
			return false
		}
		position++
	}
	digits := position
	for position < len(token) && numericDigit(token[position], base) {
		position++
	}
	if position == digits {
		return false
	}
	if base == 2 && position < len(token) && token[position] >= '0' && token[position] <= '9' {
		return false
	}
	if position == len(token) {
		return true
	}
	marker := token[position]
	if marker != 'e' && marker != 'E' && marker != 'p' && marker != 'P' {
		return false
	}
	if base == 16 && marker != 'p' && marker != 'P' {
		return true
	}
	position++
	if position < len(token) && (token[position] == '+' || token[position] == '-') {
		position++
	}
	exponentDigits := position
	for position < len(token) && numericDigit(token[position], base) {
		position++
	}
	return position > exponentDigits && position == len(token)
}

func numericDigit(value byte, base int) bool {
	if value >= '0' && value <= '9' {
		return int(value-'0') < base
	}
	return base == 16 && (value >= 'a' && value <= 'f' || value >= 'A' && value <= 'F')
}

func expressionTokenContainsControl(source string) bool {
	for _, r := range source {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func (c *ExpressionTokenCursor) Pop() (string, bool) {
	token, ok := c.Peek()
	if ok {
		c.pos, c.ready = c.next, false
	}
	return token, ok
}

func (c *ExpressionTokenCursor) Take(want string) bool {
	token, ok := c.Peek()
	if !ok || token != want {
		return false
	}
	c.Pop()
	return true
}

func (c *ExpressionTokenCursor) Done() bool {
	_, ok := c.Peek()
	return !ok
}

func numericSignPrefix(prefix string, raw bool) bool {
	if len(prefix) < 2 {
		return false
	}
	base, start := exponentLiteralBase(prefix)
	if start == len(prefix) {
		return true
	}
	last := len(prefix) - 1
	if exponentMarker(prefix, last, base) < 0 {
		return false
	}
	// The raw scan must retain invalid exponents for diagnostics.
	if raw {
		return true
	}
	_, ok := parseNativeInteger(prefix[start:last], base)
	return ok
}
