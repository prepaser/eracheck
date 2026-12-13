package literal

import (
	"strconv"
	"strings"
)

// NumericFormatInvalid recognizes the standard Int64 format selector. Any
// other multi-character value is left to .NET's custom-format implementation.
// B/b and R/r are available only in the net10 emuera-em runtime; common mode
// keeps both unknown because src1824 targets .NET Framework 4.8.
func NumericFormatInvalid(format string, engines ...string) bool {
	engine := ""
	if len(engines) > 0 {
		engine = strings.ToLower(strings.TrimSpace(engines[0]))
	}
	if engine == "emuera-em" || engine == "emuera-1824" {
		return numericFormatInvalidForEngine(format, engine)
	}
	return numericFormatInvalidForEngine(format, "emuera-em") && numericFormatInvalidForEngine(format, "emuera-1824")
}

func numericFormatInvalidForEngine(format, engine string) bool {
	runes := []rune(format)
	if len(runes) == 0 || !isASCIIFormatLetter(runes[0]) {
		return false
	}
	if len(runes) > 1 {
		for _, r := range runes[1:] {
			if r < '0' || r > '9' {
				return false
			}
		}
		precision, err := strconv.ParseUint(string(runes[1:]), 10, 64)
		if engine == "emuera-1824" && (err != nil || precision > 99) {
			return false
		}
		if engine == "emuera-em" && (err != nil || precision > 999999999) {
			return true
		}
	}
	return !numericFormatSelector(runes[0], engine)
}

func isASCIIFormatLetter(r rune) bool {
	return r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z'
}

func numericFormatSelector(r rune, engine string) bool {
	if strings.ContainsRune("CDEFGNPXcdefgnpx", r) {
		return true
	}
	if !strings.EqualFold(strings.TrimSpace(engine), "emuera-1824") {
		return r == 'B' || r == 'b' || r == 'R' || r == 'r'
	}
	return false
}
