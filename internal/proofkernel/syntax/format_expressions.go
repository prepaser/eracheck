package syntax

import "strings"

// FormatFragment distinguishes string interpolation from numeric expressions
// whose source may itself contain a remainder operator.
type FormatFragment struct {
	Source string
	String bool
}

func GuardedSafeFormatExpressions(source string) ([]string, bool) {
	var expressions []string
	ok := walkFormatFragments(source, func(fragment FormatFragment) bool {
		if !fragment.String {
			expressions = append(expressions, fragment.Source)
			return true
		}
		parts, ok := SplitTopLevel(fragment.Source)
		if !ok || len(parts) == 0 {
			return false
		}
		for _, part := range parts {
			part = strings.TrimSpace(part)
			if part == "" {
				return false
			}
			expressions = append(expressions, part)
		}
		return true
	})
	if !ok {
		return nil, false
	}
	return expressions, true
}

func GuardedFormatFragments(source string) ([]FormatFragment, bool) {
	var parts []FormatFragment
	ok := walkFormatFragments(source, func(fragment FormatFragment) bool {
		parts = append(parts, fragment)
		return true
	})
	if !ok {
		return nil, false
	}
	return parts, true
}

func walkFormatFragments(source string, visit func(FormatFragment) bool) bool {
	for index := 0; index < len(source); index++ {
		switch source[index] {
		case '\r', '\n', 0:
			return false
		case '*', '+', '=', '/', '$':
			if index+2 < len(source) && source[index+1] == source[index] && source[index+2] == source[index] {
				return false
			}
		case '{', '%':
			close := byte('}')
			if source[index] == '%' {
				close = '%'
			}
			end, ok := evaluatedFragmentEnd(source, index+1, close)
			if !ok {
				return false
			}
			fragment := strings.TrimSpace(source[index+1 : end])
			if fragment == "" || !visit(FormatFragment{Source: fragment, String: close == '%'}) {
				return false
			}
			index = end
		case '\\':
			if index+1 >= len(source) {
				return false
			}
			if source[index+1] == '@' {
				return false
			}
			index++
		}
	}
	return true
}

func evaluatedFragmentEnd(text string, start int, close byte) (int, bool) {
	depth := 0
	quoted := false
	for i := start; i < len(text); i++ {
		if quoted {
			switch text[i] {
			case '\\':
				i++
			case '"':
				quoted = false
			}
			continue
		}
		switch text[i] {
		case '"':
			quoted = true
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 {
				return 0, false
			}
		default:
			if text[i] == close && depth == 0 {
				return i, true
			}
		}
	}
	return 0, false
}
