package expr

import (
	"math"
	"math/big"
	"strconv"
	"strings"
)

type LiteralResult struct {
	Value int
	Known bool
	Fault bool
}

func ParseRuntimeInteger(text, engine string) LiteralResult {
	if text == "" {
		return LiteralResult{Known: true}
	}
	if !asciiLiteral(text) {
		return LiteralResult{}
	}
	if !asciiDigit(text[0]) && text[0] != '+' && text[0] != '-' {
		return LiteralResult{Known: true}
	}
	if (text[0] == '+' || text[0] == '-') && (len(text) == 1 || !asciiDigit(text[1])) {
		return LiteralResult{Known: true}
	}
	base := 10
	position := 0
	if text[0] == '0' && len(text) >= 2 {
		switch text[1] {
		case 'x', 'X':
			base, position = 16, 2
		case 'b', 'B':
			base, position = 2, 2
		}
	}
	if position > 0 {
		if position == len(text) || base == 16 && !hexDigit(text[position]) && text[position] != '+' && text[position] != '-' || base != 16 && !asciiDigit(text[position]) && text[position] != '+' && text[position] != '-' {
			return LiteralResult{Known: true}
		}
	}

	start := position
	if position < len(text) && (text[position] == '+' || text[position] == '-') {
		position++
	}
	digits := position
	for position < len(text) && literalDigit(text[position], base) {
		if base == 2 && text[position] != '0' && text[position] != '1' {
			return LiteralResult{Known: true, Fault: true}
		}
		position++
	}
	if position == digits {
		return LiteralResult{Known: true, Fault: true}
	}
	if base == 2 && position < len(text) && asciiDigit(text[position]) {
		return LiteralResult{Known: true, Fault: true}
	}

	value, ok := parseInteger(text[start:position], base)
	if !ok {
		return LiteralResult{Known: true, Fault: true}
	}
	if position < len(text) && (text[position] == 'e' || text[position] == 'E' || text[position] == 'p' || text[position] == 'P') {
		exponentBase := 10
		if text[position] == 'p' || text[position] == 'P' {
			exponentBase = 2
		}
		position++
		exponentStart := position
		if position < len(text) && (text[position] == '+' || text[position] == '-') {
			position++
		}
		exponentDigits := position
		for position < len(text) && literalDigit(text[position], base) {
			if base == 2 && text[position] != '0' && text[position] != '1' {
				return LiteralResult{Known: true, Fault: true}
			}
			position++
		}
		if position == exponentDigits {
			return LiteralResult{Known: true, Fault: true}
		}
		exponentValue, ok := parseInteger(text[exponentStart:position], base)
		if !ok {
			return LiteralResult{Known: true, Fault: true}
		}
		exponent := int32(exponentValue)
		if exponent != 0 {
			result := float64(value) * math.Pow(float64(exponentBase), float64(exponent))
			if math.IsNaN(result) || math.IsInf(result, 0) || result > float64(MaxInteger()) || result < float64(MinInteger()) {
				return LiteralResult{Known: true, Fault: true}
			}
			if result == float64(MaxInteger()) && strings.EqualFold(strings.TrimSpace(engine), "emuera-em") {
				value = math.MaxInt64
			} else {
				value = int64(result)
			}
		}
	}
	if position < len(text) {
		if text[position] != '.' {
			return LiteralResult{Known: true}
		}
		position++
		for position < len(text) {
			if !asciiDigit(text[position]) {
				return LiteralResult{Known: true}
			}
			position++
		}
	}
	return LiteralResult{Value: int(value), Known: true}
}

func ParseExponent(text, engine string) (int, bool, bool) {
	if text == "" || text[0] < '0' || text[0] > '9' || strings.ContainsRune(text, '_') {
		return 0, false, false
	}
	base, start := 10, 0
	if len(text) >= 2 && text[0] == '0' {
		switch text[1] {
		case 'x', 'X':
			base, start = 16, 2
		case 'b', 'B':
			base, start = 2, 2
		}
	}
	marker := -1
	for i := start; i < len(text); i++ {
		if text[i] == 'p' || text[i] == 'P' || base != 16 && (text[i] == 'e' || text[i] == 'E') {
			marker = i
			break
		}
	}
	if marker <= start || marker == len(text)-1 {
		return 0, false, false
	}
	significand := text[:marker]
	if base != 10 {
		significand = significand[2:]
	}
	value, ok := parseInteger(significand, base)
	if !ok {
		return 0, false, false
	}
	exponent, ok := parseInteger(text[marker+1:], base)
	if !ok {
		return 0, false, false
	}
	exponent = int64(int32(exponent))
	result := float64(value)
	if exponent != 0 {
		exponentBase := 10.0
		if text[marker] == 'p' || text[marker] == 'P' {
			exponentBase = 2
		}
		result *= math.Pow(exponentBase, float64(exponent))
	}
	limit := float64(math.MaxInt64)
	if math.IsNaN(result) || math.IsInf(result, 0) || result > limit || result < float64(math.MinInt64) {
		return 0, false, false
	}
	if result == limit {
		switch strings.ToLower(strings.TrimSpace(engine)) {
		case "emuera-em":
			return math.MaxInt64, true, true
		case "emuera-1824":
			return math.MinInt64, true, true
		default:
			return 0, false, true
		}
	}
	return int(result), true, true
}

func asciiLiteral(text string) bool {
	for index := 0; index < len(text); index++ {
		if text[index] > 0x7f {
			return false
		}
	}
	return true
}

func asciiDigit(value byte) bool { return value >= '0' && value <= '9' }

func hexDigit(value byte) bool {
	return asciiDigit(value) || value >= 'a' && value <= 'f' || value >= 'A' && value <= 'F'
}

func literalDigit(value byte, base int) bool {
	if base == 10 {
		return asciiDigit(value)
	}
	if base == 2 {
		return asciiDigit(value)
	}
	return hexDigit(value)
}

func parseInteger(text string, base int) (int64, bool) {
	if base == 10 {
		value, err := strconv.ParseInt(text, 10, 64)
		return value, err == nil
	}
	if strings.HasPrefix(text, "-") {
		return 0, false
	}
	text = strings.TrimPrefix(text, "+")
	value := new(big.Int)
	if _, ok := value.SetString(text, base); !ok || value.Sign() < 0 || value.BitLen() > 64 {
		return 0, false
	}
	return int64(value.Uint64()), true
}
