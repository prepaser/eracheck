package runtimelex

import "strings"

// FormattedConditionalEnd finds a conditional-form boundary. The caller
// validates condition expressions independently of the lexical boundary.
func FormattedConditionalEnd(source string, start int, validCondition func(string) bool) (int, bool) {
	if start < 0 || start+1 >= len(source) || source[start:start+2] != `\@` {
		return 0, false
	}
	marker := nextFormattedMarker(source, start+2)
	next := -1
	if marker >= 0 {
		next = nextFormattedMarker(source, marker+2)
	}
	depth := 1
	for marker >= 0 {
		if next >= 0 && conditionalStart(source[marker+2:next], validCondition) {
			depth++
		} else {
			depth--
		}
		if depth == 0 {
			if !conditionalStart(source[start+2:marker], validCondition) {
				return 0, false
			}
			return marker + 2, true
		}
		marker = next
		if marker >= 0 {
			next = nextFormattedMarker(source, marker+2)
		}
	}
	return 0, false
}

func conditionalStart(source string, validCondition func(string) bool) bool {
	i := conditionalQuestion(source)
	if i < 0 {
		return false
	}
	condition := strings.TrimSpace(source[:i])
	return condition != "" && validCondition(condition)
}

func conditionalQuestion(source string) int {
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
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				return -1
			}
			depth--
		case '?':
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func nextFormattedMarker(source string, start int) int {
	var quote QuoteState
	depth := 0
	branch := false
	for i := start; i+1 < len(source); i++ {
		if quote.InQuote() {
			quote.Consume(source, &i)
			continue
		}
		if !branch && source[i] == '"' {
			quote.Open(source, i)
			continue
		}
		if source[i] == '\\' {
			if source[i+1] == '@' {
				return i
			}
			i++
			continue
		}
		if branch {
			if source[i] == '{' || source[i] == '%' {
				if end := formattedFragmentEnd(source, i); end >= 0 {
					i = end
				}
			}
			continue
		}
		switch source[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		case '?':
			if depth == 0 {
				branch = true
			}
		}
	}
	return -1
}

func formattedFragmentEnd(source string, start int) int {
	opening := source[start]
	depth := 0
	var quote QuoteState
	for i := start + 1; i < len(source); i++ {
		if quote.InQuote() {
			quote.Consume(source, &i)
			continue
		}
		switch source[i] {
		case '"':
			quote.Open(source, i)
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if source[i] == '}' && opening == '{' && depth == 0 {
				return i
			}
			if depth > 0 {
				depth--
			}
		case '%':
			if opening == '%' && depth == 0 {
				return i
			}
		}
	}
	return -1
}
