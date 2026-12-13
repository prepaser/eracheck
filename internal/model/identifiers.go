package model

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

const invalidIdentifierSymbols = "+-*/%=!<>&|^~ \u3000\t\"(){}[],.:\\@$#?;'"

func isIdentifier(source string) bool {
	source = TrimSyntaxSpace(source, DefaultSyntaxPolicy())
	if source == "" {
		return false
	}
	first := true
	for _, r := range source {
		if (first && r >= '0' && r <= '9') || strings.ContainsRune(invalidIdentifierSymbols, r) {
			return false
		}
		first = false
	}
	return true
}

func IsVariableIdentifier(source string) bool { return isIdentifier(source) }

func IsFunctionIdentifier(source string) bool { return isIdentifier(source) }

func IsPrivateVariableIdentifier(source string) bool {
	if !isIdentifier(source) {
		return false
	}
	source = TrimSyntaxSpace(source, DefaultSyntaxPolicy())
	r, _ := utf8.DecodeRuneInString(source)
	return r > 0xffff || !unicode.IsDigit(r)
}
