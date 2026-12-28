package model

import (
	"strings"

	"github.com/prepaser/eracheck/internal/runtimelex"
)

type TopLevelCursor struct {
	source     string
	next       int
	done       bool
	printValue bool
}

func NewTopLevelCursor(source string) TopLevelCursor {
	return TopLevelCursor{source: source}
}

func NewPrintValueCursor(source string) TopLevelCursor {
	return TopLevelCursor{source: source, printValue: true}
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
		case '\'':
			if c.printValue {
				i = PrintValueRawEnd(c.source, i) - 1
			}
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

func PrintValueOperands(source string, policy SyntaxPolicy) []string {
	cursor := NewPrintValueCursor(source)
	var out []string
	for {
		part, start, _, ok := cursor.Next()
		if !ok || strings.TrimLeftFunc(source[start:], func(r rune) bool { return IsSyntaxSpaceWithPolicy(r, policy) }) == "" {
			break
		}
		out = append(out, part)
	}
	return out
}

// ValidPrintValueLiterals rejects an unfinished escape in a raw string.
func ValidPrintValueLiterals(source string) bool {
	if !strings.ContainsRune(source, '\'') {
		return true
	}
	state := runtimelex.QuoteState{}
	for i := 0; i < len(source); i++ {
		if state.InQuote() {
			state.Consume(source, &i)
			continue
		}
		if source[i] == '\\' && i+1 < len(source) && source[i+1] == '@' {
			if end, ok := runtimelex.FormattedConditionalEnd(source, i, validCursorCondition); ok {
				i = end - 1
				continue
			}
		}
		if source[i] == '"' {
			state.Open(source, i)
			continue
		}
		if source[i] != '\'' {
			continue
		}
		end := PrintValueRawEnd(source, i)
		if end == len(source) {
			escapes := 0
			for j := end - 1; j > i && source[j] == '\\'; j-- {
				escapes++
			}
			if escapes%2 != 0 {
				return false
			}
		}
		i = end - 1
	}
	return true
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
