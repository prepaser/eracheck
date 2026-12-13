package syntax

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/runtimelex"
)

const expressionPunctuation = "(),+-*/%!<>=&|?:#^~"

type tokenCursor struct {
	source         string
	policy         policy.SyntaxPolicy
	pos, next      int
	token          string
	ready          bool
	pendingInvalid bool
}

type TokenCursor struct{ inner tokenCursor }

func NewTokenCursor(source string, syntax policy.SyntaxPolicy) *TokenCursor {
	return &TokenCursor{inner: newTokenCursor(source, syntax)}
}

func (c *TokenCursor) Peek() (string, bool)  { return c.inner.peek() }
func (c *TokenCursor) Pop() (string, bool)   { return c.inner.pop() }
func (c *TokenCursor) Take(want string) bool { return c.inner.take(want) }
func (c *TokenCursor) Done() bool            { return c.inner.done() }

func newTokenCursor(source string, syntax policy.SyntaxPolicy) tokenCursor {
	fullSpace := runtimelex.FullSpaceEnabled
	if !syntax.Effective().AllowFullWidthSpace {
		fullSpace = runtimelex.FullSpaceDisabled
	}
	source, _, _ = runtimelex.NormalizeSourceMarkers(source, runtimelex.Policy{
		FullSpace:     fullSpace,
		Markers:       policy.RuntimeMarkerMode(syntax.Effective().Markers),
		Debug:         syntax.Effective().Debug,
		InlineMarkers: true,
	})
	return tokenCursor{source: source, policy: syntax}
}

func (c *tokenCursor) peek() (string, bool) {
	if c.ready {
		return c.token, true
	}
	if c.pendingInvalid {
		c.token, c.ready, c.pendingInvalid = "\x00", true, false
		return c.token, true
	}
	i := c.pos
	for i < len(c.source) {
		r, size := utf8.DecodeRuneInString(c.source[i:])
		if r == '\x00' {
			c.token, c.next, c.ready = "\x00", i+size, true
			return c.token, true
		}
		if SyntaxSpace(r, c.policy) {
			i += size
			continue
		}
		if r == '\u3000' && !c.policy.Effective().AllowFullWidthSpace {
			c.token, c.next, c.ready = "\x00", i+size, true
			return c.token, true
		}
		if r == '@' && i+2 < len(c.source) && c.source[i+1] == '"' && c.source[i+2] == '"' {
			c.token, c.next, c.ready = c.source[i:i+3], i+3, true
			return c.token, true
		}
		if r == '"' {
			return c.quotedToken(i, size)
		}
		if strings.ContainsRune(expressionPunctuation, r) {
			return c.punctuationToken(i, size)
		}
		start := i
		i = tokenEnd(c.source, i, c.policy)
		c.token, c.next, c.ready = c.source[start:i], i, true
		for _, r := range c.token {
			if unicode.IsControl(r) {
				c.token = "\x00"
				break
			}
		}
		return c.token, true
	}
	return "", false
}

func (c *tokenCursor) quotedToken(start, size int) (string, bool) {
	end, closed := quotedEnd(c.source, start+size)
	c.token, c.next, c.ready, c.pendingInvalid = c.source[start:end], end, true, !closed
	return c.token, true
}

func quotedEnd(source string, at int) (int, bool) {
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
		if r == '\\' {
			escaped = true
			continue
		}
		if r == '"' {
			return at, true
		}
	}
	return at, false
}

func QuotedEnd(source string, at int) (int, bool) { return quotedEnd(source, at) }

func QuotedState(character rune, escaped bool) (bool, bool) {
	if escaped {
		return true, false
	}
	if character == '\\' {
		return true, true
	}
	return character != '"', false
}

func (c *tokenCursor) punctuationToken(at, size int) (string, bool) {
	if at+1 < len(c.source) && doubleOperator(c.source[at:at+2]) {
		c.token, c.next, c.ready = c.source[at:at+2], at+2, true
		return c.token, true
	}
	c.token, c.next, c.ready = c.source[at:at+size], at+size, true
	return c.token, true
}

func doubleOperator(value string) bool {
	switch value {
	case "==", "!=", "<=", ">=", "&&", "||", "^^", "!&", "!|", "<<", ">>", "<>", "++", "--":
		return true
	}
	return false
}

func tokenEnd(source string, start int, syntax policy.SyntaxPolicy) int {
	at := start
	for at < len(source) {
		r, size := utf8.DecodeRuneInString(source[at:])
		if r == '\x00' {
			break
		}
		if (r == '+' || r == '-') && exponentPrefix(source[start:at]) {
			at += size
			continue
		}
		if current := syntax.Effective(); SyntaxSpace(r, current) || r == '\u3000' && !current.AllowFullWidthSpace || strings.ContainsRune(expressionPunctuation, r) {
			break
		}
		at += size
	}
	return at
}

func (c *tokenCursor) pop() (string, bool) {
	token, ok := c.peek()
	if ok {
		c.pos, c.ready = c.next, false
	}
	return token, ok
}

func (c *tokenCursor) take(want string) bool {
	token, ok := c.peek()
	if !ok || token != want {
		return false
	}
	c.pop()
	return true
}

func (c *tokenCursor) done() bool { _, ok := c.peek(); return !ok }

func SyntaxSpace(character rune, syntax policy.SyntaxPolicy) bool {
	syntax = syntax.Effective()
	return character == ' ' || character == '\t' || character == '\u3000' && syntax.AllowFullWidthSpace
}

func TrimSpace(source string, syntax policy.SyntaxPolicy) string {
	start, end := 0, len(source)
	for start < end {
		r, size := utf8.DecodeRuneInString(source[start:end])
		if !SyntaxSpace(r, syntax) {
			break
		}
		start += size
	}
	for start < end {
		r, size := utf8.DecodeLastRuneInString(source[start:end])
		if !SyntaxSpace(r, syntax) {
			break
		}
		end -= size
	}
	return source[start:end]
}

func SyntaxSpaceAt(source string, at int, syntax policy.SyntaxPolicy) bool {
	if at >= len(source) {
		return true
	}
	r, _ := utf8.DecodeRuneInString(source[at:])
	return SyntaxSpace(r, syntax)
}

func Fields(source string, syntax policy.SyntaxPolicy) []string {
	return strings.FieldsFunc(source, func(character rune) bool { return SyntaxSpace(character, syntax) })
}
