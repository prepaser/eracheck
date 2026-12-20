package runtimelex

type QuoteState struct {
	parent               *QuoteState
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

func (s *QuoteState) Consume(source string, at *int) {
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
			if end, ok := FormattedConditionalEnd(source, *at, func(string) bool { return true }); ok {
				*at = end - 1
				return
			}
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
		if s.parent != nil {
			*s = *s.parent
		} else {
			s.quoted, s.form = false, false
		}
	}
}

func (s *QuoteState) consumeBrace(source string, at int) {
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
		if at > 0 && source[at-1] == '@' {
			s.openNested()
			return
		}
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

func (s *QuoteState) consumeInterpolation(source string, at int) {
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
		if at > 0 && source[at-1] == '@' {
			s.openNested()
			return
		}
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
		if s.interpolationDepth > 0 {
			return
		}
		s.interpolation, s.interpolationDepth, s.interpolationEscaped = false, 0, false
	}
}

func (s *QuoteState) Open(source string, at int) {
	s.quoted, s.form = true, at > 0 && source[at-1] == '@'
}

func (s *QuoteState) openNested() {
	parent := *s
	*s = QuoteState{parent: &parent, quoted: true, form: true}
}

func (s QuoteState) InQuote() bool { return s.quoted }

// ClosingDelimiter returns the matching byte offset for a delimiter at offset zero.
func ClosingDelimiter(source string, open, close byte) int {
	var quote QuoteState
	depth := 0
	for i := 0; i < len(source); i++ {
		if quote.InQuote() {
			quote.Consume(source, &i)
			continue
		}
		switch source[i] {
		case '"':
			quote.Open(source, i)
		case open:
			depth++
		case close:
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}
