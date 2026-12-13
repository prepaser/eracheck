package model

import "strings"

type FormattedPart struct {
	Value   string
	Width   string
	Numeric bool
}

type FormattedBody struct {
	Parts    []FormattedPart
	Triple   bool
	Complete bool
	Invalid  bool
}

func ParseFormattedBody(source string, policy NamePolicy) FormattedBody {
	result := FormattedBody{Complete: true}
	for i := 0; i < len(source); i++ {
		switch source[i] {
		case '\\':
			if i+1 >= len(source) {
				result.Complete = false
				return result
			}
			if source[i+1] == '@' {
				result.Complete = false
			}
			i++
			continue
		case '*', '+', '=', '/', '$':
			if i+2 < len(source) && source[i] == source[i+1] && source[i] == source[i+2] {
				result.Triple = true
				i += 2
			}
			continue
		case '{', '%':
		default:
			continue
		}
		open, start, depth := source[i], i+1, 0
		quoted, escaped, end := false, false, -1
		for j := start; j < len(source); j++ {
			ch := source[j]
			if quoted {
				switch {
				case escaped:
					escaped = false
				case ch == '\\':
					escaped = true
				case ch == '"':
					quoted = false
				}
				continue
			}
			if ch == '"' {
				quoted = true
				continue
			}
			switch ch {
			case '(', '[', '{':
				depth++
			case ')', ']':
				if depth > 0 {
					depth--
				}
			case '}':
				if open == '{' && depth == 0 {
					end = j
				} else if depth > 0 {
					depth--
				}
			case '%':
				if open == '%' && depth == 0 {
					end = j
				}
			}
			if end >= 0 {
				break
			}
		}
		if end < 0 {
			result.Complete = false
			return result
		}
		part, complete, invalid := ParseFormattedPart(source[start:end], open == '{', policy)
		result.Complete = result.Complete && complete
		result.Invalid = result.Invalid || invalid
		result.Parts = append(result.Parts, part)
		i = end
	}
	return result
}

func ParseFormattedPart(source string, numeric bool, policy NamePolicy) (part FormattedPart, complete, invalid bool) {
	part.Numeric = numeric
	cursor := NewTopLevelCursor(source)
	for field := 0; ; field++ {
		item, _, _, ok := cursor.Next()
		if !ok {
			return part, complete, invalid
		}
		item = strings.TrimSpace(item)
		switch field {
		case 0:
			part.Value = item
			complete = item != ""
		case 1:
			part.Width = item
		case 2:
			if item == "" || item == "LEFT" || item == "RIGHT" {
				continue
			}
			switch policy.Match(NameVariables) {
			case NameMatchFold:
				if name := OrdinalIgnoreCaseFold(item); name == "LEFT" || name == "RIGHT" {
					continue
				}
				complete, invalid = false, true
			case NameMatchExact:
				complete, invalid = false, true
			default:
				complete = false
			}
		default:
			return part, false, true
		}
	}
}
