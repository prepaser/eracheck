package runtimelex

import (
	"strconv"
	"strings"
)

func UnescapeHTML(source string) (string, bool) {
	if !strings.ContainsRune(source, '&') {
		return source, true
	}
	var result strings.Builder
	result.Grow(len(source))
	for index := 0; index < len(source); {
		found := strings.IndexByte(source[index:], '&')
		if found < 0 {
			result.WriteString(source[index:])
			break
		}
		found += index
		result.WriteString(source[index:found])
		end := strings.IndexByte(source[found+1:], ';')
		if end <= 0 {
			return "", false
		}
		end += found + 1
		word := source[found+1 : end]
		switch strings.ToLower(word) {
		case "nbsp":
			result.WriteByte(' ')
		case "amp":
			result.WriteByte('&')
		case "gt":
			result.WriteByte('>')
		case "lt":
			result.WriteByte('<')
		case "quot":
			result.WriteByte('"')
		case "apos":
			result.WriteByte('\'')
		default:
			digits := word
			base := 10
			if len(digits) > 2 && (digits[:2] == "#x" || digits[:2] == "#X") {
				digits, base = digits[2:], 16
			} else if strings.HasPrefix(digits, "#") {
				digits = digits[1:]
			} else {
				return "", false
			}
			if base == 16 {
				if strings.HasPrefix(digits, "-") {
					return "", false
				}
				digits = strings.TrimPrefix(digits, "+")
				if strings.HasPrefix(digits, "0x") || strings.HasPrefix(digits, "0X") {
					digits = digits[2:]
				}
				if strings.HasPrefix(digits, "+") || strings.HasPrefix(digits, "-") {
					return "", false
				}
			}
			value, err := strconv.ParseInt(digits, base, 32)
			if err != nil || value < 0 || value > 0xffff {
				return "", false
			}
			result.WriteRune(rune(value))
		}
		index = end + 1
	}
	return result.String(), true
}
