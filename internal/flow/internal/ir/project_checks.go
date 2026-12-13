package ir

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/prepaser/eracheck/internal/model"
)

func ModelLocation(at Location) model.Location {
	return model.Location{File: at.File, Line: at.Line, Column: at.Column}
}

func Key(s string) string {
	s = TrimSourceSpace(s)
	for _, r := range s {
		if unicode.ToUpper(r) != r {
			return strings.ToUpper(s)
		}
	}
	return s
}

func StartsWithDigit(s string) bool {
	r, _ := utf8.DecodeRuneInString(TrimSourceSpace(s))
	return unicode.IsDigit(r)
}
