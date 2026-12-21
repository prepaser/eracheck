package xmlproof

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/prepaser/eracheck/internal/proofkernel/xmlscan"
)

// InvalidXMLXPath reports only definite delimiter failures. XPath semantics
// and namespace resolution remain runtime responsibilities.
func InvalidXMLXPath(xpath string) bool {
	if strings.TrimSpace(xpath) == "" {
		return true
	}
	quote, brackets, parentheses := byte(0), 0, 0
	for i := 0; i < len(xpath); i++ {
		c := xpath[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '[':
			brackets++
		case ']':
			if brackets == 0 {
				return true
			}
			brackets--
		case '(':
			parentheses++
		case ')':
			if parentheses == 0 {
				return true
			}
			parentheses--
		}
	}
	if quote != 0 || brackets != 0 || parentheses != 0 {
		return true
	}
	trimmed := strings.TrimSpace(xpath)
	if trimmed == "//" {
		return true
	}
	if xpathInvalidAxis(trimmed) || xpathInvalidPredicate(trimmed) || xpathInvalidFunctions(trimmed) {
		return true
	}
	return false
}

// XMLXPathCanSelectNodes proves a plain location path is a supported node-set XPath.
// Unsupported predicates, functions, unions, and namespace prefixes remain unknown.
func XMLXPathCanSelectNodes(xpath string) bool {
	xpath = trimXPathSpace(xpath)
	if xpath == "" || !utf8.ValidString(xpath) || InvalidXMLXPath(xpath) || xpathHasUnboundPrefix(xpath) {
		return false
	}
	return xpathNodeSetPath(xpath)
}

func trimXPathSpace(value string) string {
	return strings.Trim(value, " \t\r\n")
}

func xpathHasUnboundPrefix(value string) bool {
	var quote byte
	for index := 0; index < len(value); index++ {
		if quote != 0 {
			if value[index] == quote {
				quote = 0
			}
			continue
		}
		switch value[index] {
		case '\'', '"':
			quote = value[index]
		case ':':
			if index+1 >= len(value) || value[index+1] != ':' {
				return true
			}
			index++
		}
	}
	return false
}

type xpathNodeSetParser struct {
	value string
	at    int
}

func xpathNodeSetPath(value string) bool {
	value = trimXPathSpace(value)
	if value == "" || strings.Contains(value, "|") {
		return false
	}
	parser := xpathNodeSetParser{value: value}
	parser.skip()
	if value == "/" {
		return true
	}
	if parser.at < len(value) && value[parser.at] == '/' {
		parser.at++
		if parser.at < len(value) && value[parser.at] == '/' {
			parser.at++
		}
	}
	if !parser.step() {
		return false
	}
	for {
		parser.skip()
		if parser.at == len(value) {
			return true
		}
		if value[parser.at] != '/' {
			return false
		}
		parser.at++
		if parser.at < len(value) && value[parser.at] == '/' {
			parser.at++
		}
		if parser.at == len(value) || !parser.step() {
			return false
		}
	}
}

func (parser *xpathNodeSetParser) step() bool {
	parser.skip()
	if parser.at >= len(parser.value) {
		return false
	}
	switch parser.value[parser.at] {
	case '.':
		parser.at++
		if parser.at < len(parser.value) && parser.value[parser.at] == '.' {
			parser.at++
		}
		return true
	case '@':
		parser.at++
		return parser.nameOrWildcard()
	case '*':
		parser.at++
		return true
	}
	name, ok := parser.name()
	if !ok {
		return false
	}
	parser.skip()
	if parser.at+1 < len(parser.value) && parser.value[parser.at:parser.at+2] == "::" {
		if !xpathAxisName(name) {
			return false
		}
		parser.at += 2
		parser.skip()
		return parser.nameOrWildcard()
	}
	return true
}

func (parser *xpathNodeSetParser) nameOrWildcard() bool {
	if parser.at < len(parser.value) && parser.value[parser.at] == '*' {
		parser.at++
		return true
	}
	_, ok := parser.name()
	return ok
}

func (parser *xpathNodeSetParser) name() (string, bool) {
	start := parser.at
	for parser.at < len(parser.value) {
		r, size := utf8.DecodeRuneInString(parser.value[parser.at:])
		if parser.at == start {
			if !xmlscan.NameStart(r) || r == ':' {
				return "", false
			}
		} else if !xmlscan.NameChar(r) || r == ':' {
			break
		}
		parser.at += size
	}
	return parser.value[start:parser.at], parser.at > start
}

func (parser *xpathNodeSetParser) skip() {
	for parser.at < len(parser.value) && strings.ContainsRune(" \t\r\n", rune(parser.value[parser.at])) {
		parser.at++
	}
}

func xpathAxisName(name string) bool {
	switch name {
	case "ancestor", "ancestor-or-self", "attribute", "child", "descendant", "descendant-or-self", "following", "following-sibling", "parent", "preceding", "preceding-sibling", "self", "namespace":
		return true
	default:
		return false
	}
}

func xpathInvalidAxis(xpath string) bool {
	axes := map[string]bool{
		"ancestor": true, "ancestor-or-self": true, "attribute": true, "child": true, "descendant": true,
		"descendant-or-self": true, "following": true, "following-sibling": true, "parent": true,
		"preceding": true, "preceding-sibling": true, "self": true, "namespace": true,
	}
	for offset := 0; ; {
		index := xpathAxisDelimiter(xpath, offset)
		if index < 0 {
			return false
		}
		end := index - 1
		for end >= 0 && strings.ContainsRune(" \t\r\n", rune(xpath[end])) {
			end--
		}
		start := end
		for start >= 0 && (xpath[start] >= 'A' && xpath[start] <= 'Z' || xpath[start] >= 'a' && xpath[start] <= 'z' || xpath[start] == '-') {
			start--
		}
		if end < start+1 || !axes[xpath[start+1:end+1]] {
			return true
		}
		offset = index + 2
	}
}

func xpathAxisDelimiter(xpath string, start int) int {
	quote := byte(0)
	for index := start; index+1 < len(xpath); index++ {
		if quote != 0 {
			if xpath[index] == quote {
				quote = 0
			}
			continue
		}
		if xpath[index] == '\'' || xpath[index] == '"' {
			quote = xpath[index]
			continue
		}
		if xpath[index] == ':' && xpath[index+1] == ':' {
			return index
		}
	}
	return -1
}

func xpathInvalidPredicate(xpath string) bool {
	for offset := 0; offset < len(xpath); {
		start := xpathNextPredicateStart(xpath, offset)
		if start < 0 {
			return false
		}
		depth, quote := 1, byte(0)
		end := start + 1
		for end < len(xpath) && depth > 0 {
			if quote != 0 {
				if xpath[end] == quote {
					quote = 0
				}
				end++
				continue
			}
			switch xpath[end] {
			case '\'', '"':
				quote = xpath[end]
			case '[':
				depth++
			case ']':
				depth--
			}
			end++
		}
		if depth != 0 {
			return true
		}
		body := strings.TrimSpace(xpath[start+1 : end-1])
		if end < len(xpath) && (xpath[end] >= '0' && xpath[end] <= '9' || xpath[end] >= 'A' && xpath[end] <= 'Z' || xpath[end] >= 'a' && xpath[end] <= 'z' || xpath[end] == '_') {
			return true
		}
		if body == "" || xpathPredicateEndsWithOperator(body) || xpathPredicateInvalidArguments(body) {
			return true
		}
		offset = end
	}
	return false
}

func xpathPredicateInvalidArguments(value string) bool {
	depth := 0
	quote := byte(0)
	previous := byte(0)
	for at := 0; at < len(value); at++ {
		c := value[at]
		if quote != 0 {
			if c == quote {
				quote = 0
				previous = c
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case ' ', '\t', '\r', '\n':
			continue
		case '(':
			start := at
			for start > 0 && xpathNameRune(rune(value[start-1])) {
				start--
			}
			name := value[start:at]
			if name == "not" || name == "count" {
				end := at + 1
				for end < len(value) && strings.ContainsRune(" \t\r\n", rune(value[end])) {
					end++
				}
				if end < len(value) && value[end] == ')' {
					return true
				}
			}
			depth++
		case ')':
			if previous == ',' {
				return true
			}
			depth--
		case ',':
			if depth == 0 || previous == '(' || previous == ',' {
				return true
			}
		default:
			if c >= '0' && c <= '9' && previous >= '0' && previous <= '9' && at > 0 && strings.ContainsRune(" \t\r\n", rune(value[at-1])) {
				return true
			}
		}
		previous = c
	}
	return false
}

func xpathNextPredicateStart(xpath string, offset int) int {
	quote := byte(0)
	for index := offset; index < len(xpath); index++ {
		if quote != 0 {
			if xpath[index] == quote {
				quote = 0
			}
			continue
		}
		switch xpath[index] {
		case '\'', '"':
			quote = xpath[index]
		case '[':
			return index
		}
	}
	return -1
}

func xpathPredicateEndsWithOperator(value string) bool {
	needOperand, afterSlash := true, false
	for at := 0; at < len(value); {
		switch value[at] {
		case ' ', '\t', '\r', '\n':
			at++
			continue
		case '\'', '"':
			end := strings.IndexByte(value[at+1:], value[at])
			if end < 0 {
				return false
			}
			at += end + 2
			needOperand = false
		case '*':
			needOperand = !needOperand && !afterSlash
			at++
		case '/':
			if afterSlash {
				return true
			}
			needOperand = !needOperand
			at++
			if at < len(value) && value[at] == '/' {
				needOperand = true
				at++
			}
			afterSlash = true
			continue
		case '+', '-', '=', '!', '<', '>', '|', ',', '(', '[', '@', '$':
			needOperand = true
			at++
		case ')', ']':
			needOperand = false
			at++
		default:
			start := at
			if value[at] >= '0' && value[at] <= '9' {
				for at < len(value) && (value[at] >= '0' && value[at] <= '9' || value[at] == '.') {
					at++
				}
			} else {
				for at < len(value) {
					r, size := utf8.DecodeRuneInString(value[at:])
					if !xpathNameRune(r) {
						break
					}
					at += size
				}
			}
			if at == start {
				return false
			}
			token := value[start:at]
			switch token {
			case "and", "or", "mod", "div":
				needOperand = !needOperand && !afterSlash
			default:
				needOperand = strings.HasSuffix(token, ":")
			}
		}
		afterSlash = false
	}
	return needOperand
}

func xpathNameRune(value rune) bool {
	return unicode.IsLetter(value) || unicode.IsDigit(value) || unicode.Is(unicode.Mn, value) || unicode.Is(unicode.Mc, value) || strings.ContainsRune("._:-\u00b7\u0387", value)
}
