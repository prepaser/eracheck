package runtimelex

import (
	"strconv"
	"unicode"
	"unicode/utf8"
)

func HasLeadingASCIIWhitespace(source string) bool {
	return source != "" && (source[0] == ' ' || source[0] == '\t' || source[0] == '\r' || source[0] == '\n')
}

func CharacterSelectorMayBeNumeric(source string) bool {
	if len(source) > 0 && (source[0] == '+' || source[0] == '-') {
		source = source[1:]
	}
	return len(source) > 0 && source[0] >= '0' && source[0] <= '9'
}

func ParseCharacterSelectorInt(source string) (int64, error) {
	if !utf8.ValidString(source) || !CharacterSelectorMayBeNumeric(source) {
		return 0, strconv.ErrSyntax
	}
	negative := source[0] == '-'
	if source[0] == '+' || negative {
		source = source[1:]
	}
	base, start := 10, 0
	if len(source) >= 2 && source[0] == '0' {
		switch source[1] {
		case 'x', 'X':
			base, start = 16, 2
		case 'b', 'B':
			base, start = 2, 2
		}
	}
	end := start
	for end < len(source) {
		c := source[end]
		if c >= '0' && c <= '9' {
			if base == 2 && c > '1' {
				return 0, strconv.ErrSyntax
			}
			end++
			continue
		}
		if base == 16 && (c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			end++
			continue
		}
		break
	}
	if end == start {
		return 0, strconv.ErrSyntax
	}
	if end < len(source) {
		next, _ := utf8.DecodeRuneInString(source[end:])
		if unicode.IsDigit(next) || next == 'p' || next == 'P' || next == 'e' || next == 'E' {
			return 0, strconv.ErrSyntax
		}
	}
	var value int64
	if base == 10 {
		parsed, err := strconv.ParseInt(source[start:end], base, 64)
		if err != nil {
			return 0, err
		}
		value = parsed
	} else {
		parsed, err := strconv.ParseUint(source[start:end], base, 64)
		if err != nil {
			return 0, err
		}
		value = int64(parsed)
	}
	if negative {
		if value == -1<<63 {
			return 0, strconv.ErrRange
		}
		value = -value
	}
	return value, nil
}
