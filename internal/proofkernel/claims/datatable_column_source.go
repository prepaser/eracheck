package claims

import "strings"

func dataTableColumnCallWithOmitted(source string) (string, []string, bool) {
	open := strings.IndexByte(source, '(')
	if open <= 0 || !strings.HasSuffix(strings.TrimSpace(source), ")") {
		return "", nil, false
	}
	name := strings.TrimSpace(source[:open])
	if !runtimeMutationValidCallHead(name) {
		return "", nil, false
	}
	close, ok := runtimeMutationClosingParen(source, open)
	if !ok || strings.TrimSpace(source[close+1:]) != "" {
		return "", nil, false
	}
	arguments, ok := dataTableColumnArgumentsWithOmitted(source[open+1 : close])
	return name, arguments, ok
}

func dataTableColumnArgumentsWithOmitted(source string) ([]string, bool) {
	if strings.TrimSpace(source) == "" {
		return nil, true
	}
	var out []string
	start, depth := 0, 0
	var quote runtimeMutationQuoteState
	for index := 0; index < len(source); index++ {
		character := source[index]
		if quote.consume(character) {
			continue
		}
		split, valid := runtimeMutationArgumentDelimiter(character, &depth)
		if !valid {
			return nil, false
		}
		if split {
			out = append(out, strings.TrimSpace(source[start:index]))
			start = index + 1
		}
	}
	if quote.quoted || depth != 0 {
		return nil, false
	}
	out = append(out, strings.TrimSpace(source[start:]))
	return out, true
}
