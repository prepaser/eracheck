package gate

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func GuardedSafeFormatExpressions(source string) ([]string, bool) {
	var expressions []string
	for index := 0; index < len(source); index++ {
		switch source[index] {
		case '\r', '\n', 0:
			return nil, false
		case '*', '+', '=', '/', '$':
			if index+2 < len(source) && source[index+1] == source[index] && source[index+2] == source[index] {
				return nil, false
			}
		case '{', '%':
			close := byte('}')
			if source[index] == '%' {
				close = '%'
			}
			end, ok := evaluatedFragmentEnd(source, index+1, close)
			if !ok {
				return nil, false
			}
			fragment := strings.TrimSpace(source[index+1 : end])
			if close == '%' {
				parts, splitOK := pksyntax.SplitTopLevel(fragment)
				if !splitOK || len(parts) == 0 {
					return nil, false
				}
				for _, part := range parts {
					part = strings.TrimSpace(part)
					if part == "" {
						return nil, false
					}
					expressions = append(expressions, part)
				}
			} else {
				if fragment == "" {
					return nil, false
				}
				expressions = append(expressions, fragment)
			}
			index = end
		case '\\':
			if index+1 >= len(source) || source[index+1] == '@' {
				return nil, false
			}
			index++
		}
	}
	return expressions, true
}

func evaluatedFragmentEnd(source string, start int, close byte) (int, bool) {
	depth := 0
	for index := start; index < len(source); index++ {
		switch source[index] {
		case '"':
			end, ok := pksyntax.QuotedEnd(source, index+1)
			if !ok {
				return 0, false
			}
			index = end - 1
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 {
				return 0, false
			}
		default:
			if source[index] == close && depth == 0 {
				return index, true
			}
		}
	}
	return 0, false
}

func ContainsEvaluatedFormat(source string) bool {
	for index := 0; index < len(source); index++ {
		if !strings.HasPrefix(source[index:], `@"`) {
			continue
		}
		for index += 2; index < len(source); index++ {
			switch source[index] {
			case '*', '+', '=', '/', '$':
				if index+2 < len(source) && source[index+1] == source[index] && source[index+2] == source[index] {
					return true
				}
			case '\\':
				if index+1 >= len(source) || source[index+1] == '@' {
					return true
				}
				index++
			case '"':
				goto next
			case '{', '%', '\r', '\n', 0:
				return true
			}
		}
		return true
	next:
	}
	return false
}

func PureFormExpression(expression pksyntax.Ref, parameters []string, names policy.NamePolicy, found map[string]int) bool {
	if !expression.Valid() {
		return false
	}
	node := expression.Node()
	switch node.Kind {
	case pksyntax.Integer, pksyntax.String:
		return true
	case pksyntax.Identifier:
		return parameterIndex(parameters, expression.Symbol(), names) >= 0
	case pksyntax.Array:
		return node.Count == 1 && parameterIndex(parameters, expression.Symbol(), names) >= 0 && PureFormExpression(expression.Arg(0), parameters, names, found)
	case pksyntax.Unary:
		return PureFormExpression(expression.Child(node.Left), parameters, names, found)
	case pksyntax.Binary:
		if expression.Symbol() == "/" || expression.Symbol() == "%" {
			return false
		}
		return PureFormExpression(expression.Child(node.Left), parameters, names, found) && PureFormExpression(expression.Child(node.Right), parameters, names, found)
	case pksyntax.Conditional:
		return PureFormExpression(expression.Child(node.Left), parameters, names, found) && PureFormExpression(expression.Child(node.Right), parameters, names, found) && PureFormExpression(expression.Child(node.Third), parameters, names, found)
	case pksyntax.Call:
		name, ok := names.Normalize(policy.NameFunctions, expression.Symbol())
		if !ok || name == "" {
			return false
		}
		found[name]++
		for index := range int(node.Count) {
			if !PureFormExpression(expression.Arg(index), parameters, names, found) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func parameterIndex(parameters []string, name string, names policy.NamePolicy) int {
	want := pksyntax.NormalizeParameterTarget(name, names)
	if want == "" {
		return -1
	}
	for i, parameter := range parameters {
		target := pksyntax.NormalizeParameterTarget(parameter, names)
		if target == want || !strings.Contains(target, ":") && target+":0" == want {
			return i
		}
	}
	return -1
}
