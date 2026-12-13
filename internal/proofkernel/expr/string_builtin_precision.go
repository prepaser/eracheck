package expr

import (
	"strings"
	"unicode/utf8"
)

// ExactReplaceLiteral models only the common three-string form. Regex
// metacharacters and replacement substitutions remain deliberately unknown.
func ExactReplaceLiteral(source, pattern, replacement string) (string, bool) {
	if pattern == "" || !validLiteralRegex(source, pattern, replacement) || strings.Contains(replacement, "$") {
		return "", false
	}
	return replaceLiteralScan(source, pattern, replacement), true
}

func validLiteralRegex(source, pattern, replacement string) bool {
	if !utf8.ValidString(source) || !utf8.ValidString(pattern) || !utf8.ValidString(replacement) {
		return false
	}
	for i := range len(pattern) {
		if pattern[i] < 0x80 && strings.ContainsRune(`\\.+*?()|[]{}^$`, rune(pattern[i])) {
			return false
		}
	}
	return true
}

func replaceLiteralScan(source, pattern, replacement string) string {
	var out strings.Builder
	start := 0
	for start <= len(source) {
		offset := strings.Index(source[start:], pattern)
		if offset < 0 {
			out.WriteString(source[start:])
			return out.String()
		}
		end := start + offset
		out.WriteString(source[start:end])
		out.WriteString(replacement)
		start = end + len(pattern)
	}
	return out.String()
}

func ExplicitAlignment(value string) (string, bool) {
	switch strings.TrimSpace(value) {
	case "LEFT", "CENTER", "RIGHT":
		return strings.TrimSpace(value), true
	default:
		return "", false
	}
}
