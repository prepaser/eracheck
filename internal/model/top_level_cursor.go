package model

import (
	"unicode"
	"unicode/utf8"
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
	state := topLevelQuoteState{}
	for i := c.next; i < len(c.source); i++ {
		ch := c.source[i]
		if state.quoted {
			state.consume(c.source, &i)
			continue
		}
		switch ch {
		case '\\':
			if i+1 < len(c.source) && c.source[i+1] == '@' {
				if end := formattedConditionalEndWithPolicy(c.source, i, DefaultSyntaxPolicy()); end >= 0 {
					i = end
				}
			}
		case '"':
			state.quoted = true
			state.form = i > 0 && c.source[i-1] == '@'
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

type topLevelQuoteState struct {
	quoted               bool
	form                 bool
	interpolation        bool
	interpolationQuote   bool
	interpolationEscaped bool
	interpolationDepth   int
	braceDepth           int
	braceQuote           bool
	braceEscaped         bool
	conditional          bool
}

func (s *topLevelQuoteState) consume(source string, at *int) {
	ch := source[*at]
	if !s.form {
		if ch == '\\' && *at+1 < len(source) {
			*at++
		} else if ch == '"' {
			s.quoted = false
		}
		return
	}
	if s.interpolation {
		s.consumeInterpolation(source, *at)
		return
	}
	if s.braceDepth > 0 {
		s.consumeBrace(source, *at)
		return
	}
	if ch == '\\' && *at+1 < len(source) {
		if source[*at+1] == '@' {
			s.conditional = !s.conditional
		}
		*at++
		return
	}
	if ch == '{' {
		s.braceDepth = 1
		return
	}
	if ch == '%' && !s.conditional {
		s.interpolation, s.interpolationQuote, s.interpolationEscaped = true, false, false
	} else if ch == '"' && !s.conditional {
		s.quoted, s.form = false, false
	}
}

func (s *topLevelQuoteState) consumeBrace(source string, at int) {
	ch := source[at]
	if s.braceQuote {
		switch {
		case s.braceEscaped:
			s.braceEscaped = false
		case ch == '\\':
			s.braceEscaped = true
		case ch == '"':
			s.braceQuote = false
		}
		return
	}
	if ch == '"' {
		s.braceQuote = true
		return
	}
	switch ch {
	case '{':
		s.braceDepth++
	case '}':
		s.braceDepth--
	}
}

func (s *topLevelQuoteState) consumeInterpolation(source string, at int) {
	ch := source[at]
	if s.interpolationQuote {
		switch {
		case s.interpolationEscaped:
			s.interpolationEscaped = false
		case ch == '\\':
			s.interpolationEscaped = true
		case ch == '"':
			s.interpolationQuote = false
		}
		return
	}
	if ch == '"' {
		s.interpolationQuote = true
		return
	}
	switch ch {
	case '(', '[', '{':
		s.interpolationDepth++
	case ')', ']', '}':
		if s.interpolationDepth > 0 {
			s.interpolationDepth--
		}
	case '%':
		if s.interpolationDepth > 0 && topLevelModuloPercent(source, at) {
			return
		}
		s.interpolation, s.interpolationDepth, s.interpolationEscaped = false, 0, false
	}
}

func topLevelModuloPercent(source string, at int) bool {
	if at <= 0 || at+1 >= len(source) {
		return false
	}
	before, _ := utf8.DecodeLastRuneInString(source[:at])
	after, _ := utf8.DecodeRuneInString(source[at+1:])
	if IsSyntaxSpace(before) && IsSyntaxSpace(after) {
		return true
	}
	return expressionValueEnd(before) && expressionValueStart(after)
}

func expressionValueEnd(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == ')' || r == ']'
}

func expressionValueStart(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '(' || r == '+' || r == '-' || r == '~' || r == '!'
}
