package model

import (
	"strings"

	"github.com/prepaser/eracheck/internal/runtimelex"
)

type TopLevelCursor struct {
	source string
	next   int
	done   bool
}

func NewTopLevelCursor(source string) TopLevelCursor {
	return TopLevelCursor{source: source}
}

func (c *TopLevelCursor) Next() (string, int, int, bool) {
	if c.done {
		return "", 0, 0, false
	}
	start, depth := c.next, 0
	state := runtimelex.QuoteState{}
	for i := c.next; i < len(c.source); i++ {
		ch := c.source[i]
		if state.InQuote() {
			state.Consume(c.source, &i)
			continue
		}
		switch ch {
		case '\\':
			if i+1 < len(c.source) && c.source[i+1] == '@' {
				if end, ok := runtimelex.FormattedConditionalEnd(c.source, i, validCursorCondition); ok {
					i = end - 1
				}
			}
		case '"':
			state.Open(c.source, i)
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				c.next = i + 1
				return c.source[start:i], start, i, true
			}
		}
	}
	c.done = true
	return c.source[start:], start, len(c.source), true
}

func validCursorCondition(source string) bool {
	store := NewExprStore()
	_, ok := ParseExecutionExpressionWithPolicy(&store, source, DefaultSyntaxPolicy())
	return ok
}

// PrintValueOperands preserves apostrophe literals, including escaped commas.
func PrintValueOperands(source string, policy SyntaxPolicy) []string {
	var out []string
	for len(source) > 0 {
		raw := source
		start := len(raw) - len(strings.TrimLeftFunc(raw, func(r rune) bool { return IsSyntaxSpaceWithPolicy(r, policy) }))
		if start == len(raw) {
			break
		}
		end := start
		if raw[start] == '\'' {
			end = PrintValueRawEnd(raw, start)
		} else {
			cursor := NewTopLevelCursor(raw)
			_, _, end, _ = cursor.Next()
		}
		out = append(out, raw[:end])
		if end == len(raw) {
			break
		}
		source = raw[end+1:]
	}
	return out
}

func PrintValueRawEnd(source string, start int) int {
	end := start + 1
	for end < len(source) && source[end] != ',' {
		if source[end] == '\\' && end+1 < len(source) {
			end++
		}
		end++
	}
	return end
}
