package ir

import (
	"strings"
)

func AssignmentEqual(s string) int {
	quoted, escaped := false, false
	for i := 0; i < len(s); i++ {
		if quoted {
			switch {
			case escaped:
				escaped = false
			case s[i] == '\\':
				escaped = true
			case s[i] == '"':
				quoted = false
			}
			continue
		}
		if s[i] == '"' {
			quoted = true
			continue
		}
		if s[i] != '=' {
			continue
		}
		if i+1 < len(s) && s[i+1] == '=' {
			continue
		}
		if i > 0 && strings.ContainsRune("=!<>", rune(s[i-1])) {
			continue
		}
		return i
	}
	return -1
}
