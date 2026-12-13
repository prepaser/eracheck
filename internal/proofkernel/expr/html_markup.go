package expr

import (
	"strconv"
	"strings"
)

func HTMLStringLinesConsumesMarkup(source string) bool {
	return scanHTMLStringLinesMarkup(source, false)
}

func HTMLStringLinesConsumesZeroWidthMarkup(source string) bool {
	return scanHTMLStringLinesMarkup(source, true)
}

func scanHTMLStringLinesMarkup(source string, allowNewline bool) bool {
	var ok bool
	if source, ok = unescapeHTMLMarkup(source); !ok {
		return false
	}
	depth := 0
	for offset := 0; offset < len(source); {
		if allowNewline && source[offset] == '\n' {
			offset++
			continue
		}
		if source[offset] != '<' {
			return false
		}
		end := htmlTagEnd(source, offset+1)
		if end < 0 {
			return false
		}
		body := source[offset+1 : end]
		if strings.ContainsRune(body, '<') {
			return false
		}
		closing := len(body) > 0 && body[0] == '/'
		if closing {
			body = body[1:]
		}
		nameEnd := strings.IndexByte(body, ' ')
		if nameEnd < 0 {
			nameEnd = len(body)
		}
		name := body[:nameEnd]
		if name == "img" || name == "shape" {
			return false
		}
		if name == "br" {
			if body != "br" {
				return false
			}
			if closing {
				if depth == 0 {
					return false
				}
				depth--
			}
		} else if closing {
			if depth == 0 {
				return false
			}
			depth--
		} else {
			depth++
		}
		offset = end + 1
	}
	return depth == 0
}

func HTMLStringLinesStalls(source string) bool {
	var ok bool
	if source, ok = unescapeHTMLMarkup(source); !ok || source == "" || strings.ContainsRune(source, '&') {
		return false
	}
	depth := 0
	for source != "" {
		if source[0] != '<' {
			return false
		}
		end := htmlTagEnd(source, 1)
		if end < 0 {
			return false
		}
		body := source[1:end]
		if body == "" || strings.ContainsRune(body, '<') {
			return false
		}
		if body[0] == '/' {
			if depth == 0 {
				return false
			}
			depth--
			source = source[end+1:]
			continue
		}
		name, _, _ := strings.Cut(body, " ")
		if name == "img" || name == "shape" || name == "br" && body != "br" {
			return false
		}
		if name != "br" {
			depth++
		}
		source = source[end+1:]
	}
	return depth != 0
}

func HTMLStringLinesInvalidEntity(source string) bool {
	_, ok := unescapeHTMLMarkup(source)
	return !ok
}

func HTMLStringLinesWidthNonPositive(width int32, fontSize int) bool {
	if fontSize < 0 {
		return width == 0 || width == -1
	}
	if fontSize == 0 {
		fontSize = 18
	}
	pixels := int32(int64(width)*int64(fontSize)) / 2
	return pixels <= 0
}

func HTMLStringLinesWidthZero(width int32, fontSize int) bool {
	if fontSize < 0 {
		return width == 0
	}
	if fontSize == 0 {
		fontSize = 18
	}
	return int32(int64(width)*int64(fontSize))/2 == 0
}

func htmlTagEnd(source string, start int) int {
	end := strings.IndexByte(source[start:], '>')
	if end < 0 {
		return -1
	}
	return start + end
}

func unescapeHTMLMarkup(source string) (string, bool) {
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
