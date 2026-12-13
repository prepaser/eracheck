package xmlproof

import (
	"strconv"
	"strings"
)

type xpathCall struct {
	name        string
	start       int
	open        int
	commas      int
	hasValue    bool
	brackets    int
	unknownName bool
}

// xpathInvalidFunctions checks definite function, node-test, and scalar-result failures.
func xpathInvalidFunctions(value string) bool {
	var stack []xpathCall
	quote := byte(0)
	brackets := 0
	for at := 0; at < len(value); at++ {
		c := value[at]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			if len(stack) != 0 {
				stack[len(stack)-1].hasValue = true
			}
			continue
		}
		if c == '[' {
			brackets++
		} else if c == ']' {
			brackets--
		}
		switch c {
		case '(':
			if len(stack) != 0 {
				stack[len(stack)-1].hasValue = true
			}
			end := at
			for end > 0 && strings.ContainsRune(" \t\r\n", rune(value[end-1])) {
				end--
			}
			start := end
			for start > 0 && (value[start-1] >= 'a' && value[start-1] <= 'z' || value[start-1] >= 'A' && value[start-1] <= 'Z' || value[start-1] == '-') {
				start--
			}
			name := value[start:end]
			if name == "and" || name == "or" || name == "div" || name == "mod" {
				name = ""
			}
			unknownName := false
			if start > 0 && ((value[start-1] == ':' && (start < 2 || value[start-2] != ':')) ||
				value[start-1] >= 0x80 || value[start-1] != ':' && xpathNameRune(rune(value[start-1]))) {
				unknownName = name != ""
				name = ""
			}
			stack = append(stack, xpathCall{name: name, start: start, open: at, brackets: brackets, unknownName: unknownName})
		case ')':
			if len(stack) == 0 {
				return true
			}
			call := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if !call.hasValue && call.commas > 0 {
				return true
			}
			if call.unknownName {
				continue
			}
			if call.name == "" {
				if !call.hasValue || call.commas != 0 {
					return true
				}
				continue
			}
			count := call.commas
			if call.hasValue {
				count++
			}
			min, max, scalar, known := xpathFunctionArity(call.name)
			if !known || count < min || max >= 0 && count > max {
				return true
			}
			if count == 1 && xpathInvalidArgumentType(call.name, strings.TrimSpace(value[call.open+1:at])) {
				return true
			}
			if scalar && call.start == 0 && at == len(value)-1 {
				return true
			}
		case ',':
			if len(stack) != 0 && brackets == stack[len(stack)-1].brackets {
				if !stack[len(stack)-1].hasValue {
					return true
				}
				stack[len(stack)-1].commas++
				stack[len(stack)-1].hasValue = false
			}
		default:
			if len(stack) != 0 && !strings.ContainsRune(" \t\r\n", rune(c)) {
				stack[len(stack)-1].hasValue = true
			}
		}
	}
	return false
}

func xpathFunctionArity(name string) (min, max int, scalar, known bool) {
	switch name {
	case "node", "text", "comment":
		return 0, 0, false, true
	case "processing-instruction":
		return 0, 1, false, true
	case "last", "position", "true", "false":
		return 0, 0, true, true
	case "count", "id", "boolean", "not", "lang", "sum", "floor", "ceiling", "round":
		return 1, 1, name != "id", true
	case "local-name", "namespace-uri", "name", "string", "string-length", "normalize-space", "number":
		return 0, 1, true, true
	case "starts-with", "contains", "substring-before", "substring-after":
		return 2, 2, true, true
	case "concat":
		return 2, -1, true, true
	case "substring":
		return 2, 3, true, true
	case "translate":
		return 3, 3, true, true
	default:
		return 0, 0, false, false
	}
}

func xpathInvalidArgumentType(name, argument string) bool {
	stringLiteral := len(argument) >= 2 && (argument[0] == '\'' || argument[0] == '"') && argument[len(argument)-1] == argument[0] && !strings.ContainsRune(argument[1:len(argument)-1], rune(argument[0]))
	if name == "processing-instruction" {
		return !stringLiteral
	}
	switch name {
	case "count", "sum", "local-name", "namespace-uri", "name":
	default:
		return false
	}
	if stringLiteral {
		return true
	}
	if _, err := strconv.ParseFloat(argument, 64); err == nil {
		return true
	}
	at := strings.IndexByte(argument, '(')
	if at <= 0 || !strings.HasSuffix(argument, ")") {
		return false
	}
	_, _, scalar, known := xpathFunctionArity(strings.TrimSpace(argument[:at]))
	return known && scalar
}
