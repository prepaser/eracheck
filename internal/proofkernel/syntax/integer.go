package syntax

import (
	"math"
	"strconv"
	"strings"
)

func ParseInteger(token string) (int, bool) {
	if token == "" || token[0] < '0' || token[0] > '9' || strings.ContainsRune(token, '_') {
		return 0, false
	}
	if value, ok := parseExponent(token); ok {
		return value, true
	}
	base, start := exponentBase(token)
	value, ok := parseNativeInteger(token[start:], base)
	if !ok || int64(int(value)) != value {
		return 0, false
	}
	return int(value), true
}

func exponentPrefix(prefix string) bool {
	if len(prefix) < 2 {
		return false
	}
	lower := strings.ToLower(prefix)
	marker, significand, base := lower[len(lower)-1], prefix[:len(prefix)-1], 10
	if strings.HasPrefix(lower, "0x") {
		if marker != 'p' {
			return false
		}
		base, significand = 16, significand[2:]
	} else if strings.HasPrefix(lower, "0b") {
		if marker != 'e' && marker != 'p' {
			return false
		}
		base, significand = 2, significand[2:]
	} else if marker != 'e' && marker != 'p' {
		return false
	}
	_, ok := parseNativeInteger(significand, base)
	return ok
}

func parseExponent(token string) (int, bool) {
	base, start := exponentBase(token)
	marker := exponentMarker(token, start, base)
	if marker <= 0 || marker >= len(token)-1 {
		return 0, false
	}
	significand, exponent, ok := exponentParts(token, marker, base)
	if !ok {
		return 0, false
	}
	return exponentValue(significand, exponent, token[marker])
}

func exponentBase(token string) (int, int) {
	if len(token) >= 2 && token[0] == '0' {
		if token[1] == 'x' || token[1] == 'X' {
			return 16, 2
		}
		if token[1] == 'b' || token[1] == 'B' {
			return 2, 2
		}
	}
	return 10, 0
}

func exponentMarker(token string, start, base int) int {
	for i := start; i < len(token); i++ {
		character := token[i]
		if character >= 'A' && character <= 'Z' {
			character += 'a' - 'A'
		}
		if character == 'p' || character == 'e' && base != 16 {
			return i
		}
	}
	return -1
}

func exponentParts(token string, marker, base int) (int64, int64, bool) {
	significand := token[:marker]
	if base != 10 {
		significand = significand[2:]
	}
	value, ok := parseNativeInteger(significand, base)
	if !ok {
		return 0, 0, false
	}
	exponent, ok := parseNativeInteger(token[marker+1:], base)
	if !ok {
		return 0, 0, false
	}
	return value, exponent, true
}

func exponentValue(significand, exponent int64, marker byte) (int, bool) {
	exponent = int64(int32(exponent))
	base := 10.0
	if marker == 'p' || marker == 'P' {
		base = 2
	}
	if exponent == 0 {
		if int64(int(significand)) != significand {
			return 0, false
		}
		return int(significand), true
	}
	result := float64(significand) * math.Pow(base, float64(int32(exponent)))
	if math.IsNaN(result) || math.IsInf(result, 0) || result >= float64(math.MaxInt64) || result < float64(math.MinInt64) {
		return 0, false
	}
	value := int64(result)
	if int64(int(value)) != value {
		return 0, false
	}
	return int(value), true
}

func parseNativeInteger(token string, base int) (int64, bool) {
	if base == 10 {
		value, err := strconv.ParseInt(token, base, 64)
		return value, err == nil
	}
	if token == "" {
		return 0, false
	}
	negative := token[0] == '-'
	if negative {
		return 0, false
	}
	if token[0] == '+' {
		value, err := strconv.ParseUint(token[1:], base, 64)
		if err != nil {
			return 0, false
		}
		return int64(value), true
	}
	value, err := strconv.ParseUint(token, base, 64)
	return int64(value), err == nil
}

func DecodeString(source string) string {
	var out strings.Builder
	for i := 0; i < len(source); i++ {
		if source[i] != '\\' || i+1 == len(source) {
			out.WriteByte(source[i])
			continue
		}
		i++
		switch source[i] {
		case '\n':
		case 's':
			out.WriteByte(' ')
		case 'S':
			out.WriteString("　")
		case 't':
			out.WriteByte('\t')
		case 'n':
			out.WriteByte('\n')
		default:
			out.WriteByte(source[i])
		}
	}
	return out.String()
}
