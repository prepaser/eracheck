package model

import (
	"strings"
	"unicode"
)

func InvariantUpper(value string) string {
	return strings.Map(func(r rune) rune {
		// .NET invariant uppercasing leaves dotless i unchanged.
		if r == '\u0131' {
			return r
		}
		return unicode.ToUpper(r)
	}, value)
}
