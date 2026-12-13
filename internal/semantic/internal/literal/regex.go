package literal

import (
	"math"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// RegexInvalid is deliberately independent of Go's regexp
// package: .NET supports constructs such as named groups, backreferences,
// balancing groups, and inline options that Go rejects.
func RegexInvalid(pattern string) bool {
	if invalidRegexCharacterClass(pattern) {
		return true
	}
	groups := 0
	groupNames := make(map[string]bool, 4)
	groupNames["0"] = true
	explicitCaptureSlots := make(map[int]bool)
	namedCaptureNames := make([]string, 0, 4)
	namedCaptureSeen := make(map[string]bool, 4)
	unnamedCaptureCount := 0
	groupReferences := make([]string, 0, 4)
	numericReferences := make([]string, 0, 4)
	numericConditions := make([]string, 0, 2)
	groupSubtractions := make([]string, 0, 2)
	groupModes := make([]regexGroupMode, 0, 4)
	class := false
	classFirst := false
	classNegated := false
	atom := false
	quantified := false
	lazy := false
	xMode := false
	explicitCapture := false

	for i := 0; i < len(pattern); {
		c := pattern[i]
		if class {
			if c == '\\' {
				next, ok := consumeRegexEscape(pattern, i+1)
				if !ok {
					return true
				}
				i = next
				classFirst = false
				continue
			}
			if c == '^' && classFirst && !classNegated {
				classNegated = true
				i++
				continue
			}
			if c == ']' && !classFirst {
				class = false
				atom = true
				i++
				continue
			}
			classFirst = false
			i++
			continue
		}
		if xMode && c == '#' {
			for i < len(pattern) && pattern[i] != '\n' {
				i++
			}
			continue
		}
		if xMode && (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
			i++
			continue
		}

		switch c {
		case '\\':
			if name, next, reference := regexNamedReference(pattern, i+1); reference {
				if name == "" {
					return true
				}
				groupReferences = append(groupReferences, name)
				i, atom, quantified, lazy = next, true, false, false
				break
			}
			next, ok := consumeRegexEscape(pattern, i+1)
			if !ok {
				return true
			}
			if i+1 < len(pattern) && pattern[i+1] >= '0' && pattern[i+1] <= '9' {
				numericReferences = append(numericReferences, pattern[i+1:next])
			}
			i, atom, quantified, lazy = next, true, false, false
		case '[':
			class, classFirst, classNegated = true, true, false
			atom, quantified, lazy = false, false, false
			i++
		case '(':
			comment := i+2 < len(pattern) && pattern[i+2] == '#'
			next, zeroWidth, ok := consumeRegexGroupPrefix(pattern, i)
			if !ok {
				return true
			}
			if condition, numeric := regexNumericCondition(pattern, i); numeric {
				numericConditions = append(numericConditions, condition)
			}
			mode := regexGroupMode{restore: !zeroWidth, previous: xMode, previousCapture: explicitCapture}
			if option, scoped, optionOK := regexInlineOptionsInfo(pattern, i); optionOK {
				if nextX, changesX := regexOptionXState(option, xMode); changesX {
					xMode = nextX
				}
				if nextCapture, changesCapture := regexOptionNState(option, explicitCapture); changesCapture {
					explicitCapture = nextCapture
				}
				if !zeroWidth && scoped {
					groupModes = append(groupModes, mode)
				} else if !zeroWidth && !scoped {
					groupModes = append(groupModes, mode)
				}
			} else if !zeroWidth {
				groupModes = append(groupModes, mode)
			}
			if capture, name, subtract := regexGroupDefinition(pattern, i); capture {
				if subtract != "" {
					groupSubtractions = append(groupSubtractions, subtract)
				}
				if name != "" {
					groupNames[name] = true
					if value, err := strconv.Atoi(name); err == nil && value > 0 {
						explicitCaptureSlots[value] = true
					} else if !namedCaptureSeen[name] {
						namedCaptureSeen[name] = true
						namedCaptureNames = append(namedCaptureNames, name)
					}
				} else if subtract == "" && !explicitCapture {
					unnamedCaptureCount++
				}
			}
			i = next
			if zeroWidth {
				if !comment {
					atom, quantified, lazy = false, false, false
				}
			} else {
				groups++
				atom, quantified, lazy = false, false, false
			}
		case ')':
			if groups == 0 {
				return true
			}
			groups--
			if mode := groupModes[len(groupModes)-1]; mode.restore {
				xMode = mode.previous
				explicitCapture = mode.previousCapture
			}
			groupModes = groupModes[:len(groupModes)-1]
			atom, quantified, lazy = true, false, false
			i++
		case '*', '+':
			if !atom || quantified {
				return true
			}
			atom, quantified, lazy = false, true, false
			i++
		case '?':
			if quantified {
				if lazy {
					return true
				}
				lazy = true
				i++
				continue
			}
			if !atom {
				return true
			}
			atom, quantified, lazy = false, true, false
			i++
		case '{':
			next, valid, definite := regexQuantifier(pattern, i)
			if definite {
				if !atom || !valid {
					return true
				}
				atom, quantified, lazy = false, true, false
				i = next
			} else {
				atom, quantified, lazy = true, false, false
				i++
			}
		case '|':
			atom, quantified, lazy = false, false, false
			i++
		default:
			atom, quantified, lazy = true, false, false
			i++
		}
	}
	numericCaptureSlots := regexCaptureSlots(explicitCaptureSlots, namedCaptureNames, unnamedCaptureCount)
	for _, name := range groupReferences {
		if !regexGroupNameDefined(name, groupNames, numericCaptureSlots) {
			return true
		}
	}
	for _, name := range numericReferences {
		if !numericCaptureSlots[name] && !regexOctalEscape(name) {
			return true
		}
	}
	for _, name := range numericConditions {
		if !regexGroupNameDefined(name, nil, numericCaptureSlots) {
			return true
		}
	}
	for _, name := range groupSubtractions {
		if !regexGroupNameDefined(name, groupNames, numericCaptureSlots) {
			return true
		}
	}
	return class || groups != 0
}

func invalidRegexCharacterClass(pattern string) bool {
	xMode := false
	modes := make([]bool, 0, 4)
	for i := 0; i < len(pattern); {
		if pattern[i] == '\\' {
			next, ok := consumeRegexEscape(pattern, i+1)
			if ok {
				i = next
			} else {
				i += 2
			}
			continue
		}
		if xMode && pattern[i] == '#' {
			if end := strings.IndexByte(pattern[i:], '\n'); end >= 0 {
				i += end + 1
			} else {
				return false
			}
			continue
		}
		if strings.HasPrefix(pattern[i:], "(?#") {
			end := strings.IndexByte(pattern[i+3:], ')')
			if end < 0 {
				return false
			}
			i += end + 4
			continue
		}
		if pattern[i] == '(' {
			if option, scoped, ok := regexInlineOptionsInfo(pattern, i); ok {
				previousX := xMode
				if nextX, changesX := regexOptionXState(option, xMode); changesX {
					xMode = nextX
				}
				if scoped {
					modes = append(modes, previousX)
				}
				i = regexClassGroupPrefixEnd(pattern, i, scoped)
				continue
			}
			modes = append(modes, xMode)
			i++
			continue
		}
		if pattern[i] == ')' && len(modes) > 0 {
			xMode = modes[len(modes)-1]
			modes = modes[:len(modes)-1]
			i++
			continue
		}
		if pattern[i] == '[' {
			end, invalid := scanRegexCharacterClass(pattern, i)
			if invalid {
				return true
			}
			i = end
			continue
		}
		i++
	}
	return false
}

func regexClassGroupPrefixEnd(pattern string, at int, scoped bool) int {
	if scoped {
		end := at + 2
		for end < len(pattern) && pattern[end] != ':' && pattern[end] != ')' {
			end++
		}
		if end < len(pattern) && pattern[end] == ':' {
			return end + 1
		}
	}
	end := strings.IndexByte(pattern[at+2:], ')')
	if end < 0 {
		return at + 1
	}
	return at + 2 + end + 1
}

func scanRegexCharacterClass(pattern string, start int) (int, bool) {
	depth, first := 1, true
	negated := false
	var previous rune
	previousKnown := false
	previousWasHyphen := false
	previousEscaped := false
	rangeEnd := false
	for i := start + 1; i < len(pattern); {
		if pattern[i] == '\\' {
			next, ok := consumeRegexEscape(pattern, i+1)
			if !ok {
				return len(pattern), false
			}
			if value, exact := regexClassEscapeRune(pattern, i+1, next); exact {
				previous, previousKnown, previousWasHyphen, first = regexClassRangeUnit(value, false), true, false, false
				previousEscaped = true
			} else {
				previousKnown, previousWasHyphen, first = false, false, false
			}
			if rangeEnd {
				previousKnown, rangeEnd = false, false
			}
			i = next
			continue
		}
		if pattern[i] == '[' && depth == 1 && previousWasHyphen {
			depth++
			previousKnown, previousWasHyphen, first, negated, rangeEnd = false, false, true, false, false
			i++
			continue
		}
		if pattern[i] == ']' {
			if first {
				previous, previousKnown, previousWasHyphen, first = ']', true, false, false
				i++
				continue
			}
			depth--
			if depth == 0 {
				return i + 1, false
			}
			previousKnown, previousWasHyphen, first = false, false, false
			i++
			continue
		}
		if pattern[i] == '^' && first && !negated {
			negated = true
			previousKnown, previousWasHyphen = false, false
			i++
			continue
		}
		if pattern[i] == '-' {
			if rangeEnd {
				previousKnown, previousWasHyphen, first, rangeEnd = false, false, false, false
				i++
				continue
			}
			if first {
				previous, previousKnown, previousWasHyphen, first = '-', true, false, false
				previousEscaped = false
				i++
				continue
			}
			if previousKnown && i+1 < len(pattern) && pattern[i+1] != ']' && pattern[i+1] != '[' {
				next, ok := regexClassAtom(pattern, i+1)
				if ok && !next.exact && pattern[i+1] == '\\' && strings.ContainsRune("dDwWsSpP", rune(pattern[i+2])) && (previous != '-' || !previousEscaped) {
					return i, true
				}
				if ok && next.exact && (previous != '-' || !previousEscaped) && next.value < previous {
					return i, true
				}
				rangeEnd = ok
			}
			previousKnown, previousWasHyphen, first = false, true, false
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(pattern[i:])
		if r == utf8.RuneError && size == 1 {
			return i, true
		}
		previous, previousKnown, previousWasHyphen, first = regexClassRangeUnit(r, false), true, false, false
		previousEscaped = false
		if rangeEnd {
			previousKnown, rangeEnd = false, false
		}
		i += size
	}
	return len(pattern), true
}

type regexClassAtomValue struct {
	value rune
	exact bool
}

func regexClassAtom(pattern string, at int) (regexClassAtomValue, bool) {
	if at >= len(pattern) {
		return regexClassAtomValue{}, false
	}
	if pattern[at] == '\\' {
		next, ok := consumeRegexEscape(pattern, at+1)
		if !ok {
			return regexClassAtomValue{}, false
		}
		value, exact := regexClassEscapeRune(pattern, at+1, next)
		return regexClassAtomValue{value: regexClassRangeUnit(value, true), exact: exact}, true
	}
	r, size := utf8.DecodeRuneInString(pattern[at:])
	return regexClassAtomValue{value: regexClassRangeUnit(r, true), exact: size > 0}, true
}

func regexClassRangeUnit(value rune, first bool) rune {
	if value <= 0xffff {
		return value
	}
	high, low := utf16.EncodeRune(value)
	if first {
		return high
	}
	return low
}

func regexClassEscapeRune(pattern string, at, next int) (rune, bool) {
	if at >= len(pattern) || next <= at {
		return 0, false
	}
	if pattern[at] == 'x' && next-at == 3 {
		value, err := strconv.ParseUint(pattern[at+1:next], 16, 8)
		return rune(value), err == nil
	}
	if pattern[at] == 'u' && next-at == 5 {
		value, err := strconv.ParseUint(pattern[at+1:next], 16, 16)
		return rune(value), err == nil
	}
	if next-at == 1 {
		switch pattern[at] {
		case 'a':
			return '\a', true
		case 'b':
			return '\b', true
		case 'e':
			return '\x1b', true
		case 'f':
			return '\f', true
		case 'n':
			return '\n', true
		case 'r':
			return '\r', true
		case 't':
			return '\t', true
		case 'v':
			return '\v', true
		case '0':
			return 0, true
		case '\\':
			return '\\', true
		}
	}
	if pattern[at] == 'c' && next-at == 2 && validRegexControlChar(pattern[at+1]) {
		return rune(pattern[at+1] & 0x1f), true
	}
	if strings.ContainsRune("dDsSwWpPAbBzZG", rune(pattern[at])) {
		return 0, false
	}
	r, size := utf8.DecodeRuneInString(pattern[at:])
	return r, size == next-at
}

func regexOctalEscape(value string) bool {
	return len(value) >= 1 && (value[0] == '0' || len(value) >= 2 && value[0] >= '1' && value[0] <= '7')
}

func regexNumericCondition(pattern string, at int) (string, bool) {
	if at+3 >= len(pattern) || pattern[at] != '(' || pattern[at+1] != '?' || pattern[at+2] != '(' {
		return "", false
	}
	end := regexConditionEnd(pattern, at+3)
	if end < 0 {
		return "", false
	}
	condition := pattern[at+3 : end]
	return condition, allASCIIRegexDigits(condition)
}

func regexGroupNameDefined(name string, names, numeric map[string]bool) bool {
	if names[name] {
		return true
	}
	if numeric[name] {
		return true
	}
	canonical, ok := canonicalRegexNumericName(name)
	return ok && numeric[canonical]
}

func canonicalRegexNumericName(name string) (string, bool) {
	if !allASCIIRegexDigits(name) {
		return "", false
	}
	value, err := strconv.ParseUint(name, 10, 32)
	if err != nil {
		return "", false
	}
	return strconv.FormatUint(value, 10), true
}

func regexCaptureSlots(explicit map[int]bool, named []string, unnamed int) map[string]bool {
	numeric := map[string]bool{"0": true}
	for value := range explicit {
		numeric[strconv.Itoa(value)] = true
	}
	for value := 1; value <= unnamed; value++ {
		numeric[strconv.Itoa(value)] = true
	}
	next := unnamed + 1
	for range named {
		for explicit[next] {
			next++
		}
		numeric[strconv.Itoa(next)] = true
		next++
	}
	return numeric
}

func regexGroupDefinition(pattern string, at int) (capture bool, name, subtract string) {
	if at+1 >= len(pattern) || pattern[at+1] != '?' {
		return true, "", ""
	}
	if at+3 >= len(pattern) {
		return false, "", ""
	}
	delimiter := pattern[at+2]
	if delimiter != '<' && delimiter != '\'' {
		return false, "", ""
	}
	if at+3 < len(pattern) && (pattern[at+3] == '=' || pattern[at+3] == '!') {
		return false, "", ""
	}
	endChar := byte('>')
	if delimiter == '\'' {
		endChar = '\''
	}
	end := strings.IndexByte(pattern[at+3:], endChar)
	if end < 0 {
		return false, "", ""
	}
	definition := pattern[at+3 : at+3+end]
	if separator := strings.IndexByte(definition, '-'); separator >= 0 {
		return true, definition[:separator], definition[separator+1:]
	}
	return true, definition, ""
}

func regexNamedReference(pattern string, at int) (name string, next int, reference bool) {
	if at >= len(pattern) || pattern[at] != 'k' || at+1 >= len(pattern) || (pattern[at+1] != '<' && pattern[at+1] != '\'') {
		return "", 0, false
	}
	endChar := byte('>')
	if pattern[at+1] == '\'' {
		endChar = '\''
	}
	end := strings.IndexByte(pattern[at+2:], endChar)
	if end < 1 {
		return "", 0, true
	}
	name = pattern[at+2 : at+2+end]
	if !validRegexReferenceName(name) {
		return "", 0, true
	}
	return name, at + 2 + end + 1, true
}

func validRegexReferenceName(name string) bool {
	if allASCIIRegexDigits(name) {
		_, ok := canonicalRegexNumericName(name)
		return ok
	}
	return validRegexGroupName(name)
}

type regexGroupMode struct {
	restore         bool
	previous        bool
	previousCapture bool
}

func consumeRegexGroupPrefix(pattern string, at int) (next int, zeroWidth, ok bool) {
	if at+1 >= len(pattern) || pattern[at+1] != '?' {
		return at + 1, false, true
	}
	if at+2 >= len(pattern) {
		return 0, false, false
	}
	switch pattern[at+2] {
	case ':', '=', '!', '>':
		return at + 3, false, true
	case '#':
		end := strings.IndexByte(pattern[at+3:], ')')
		if end < 0 {
			return 0, false, false
		}
		return at + 3 + end + 1, true, true
	case '<':
		if at+3 < len(pattern) && (pattern[at+3] == '=' || pattern[at+3] == '!') {
			return at + 4, false, true
		}
		end := strings.IndexByte(pattern[at+3:], '>')
		if end < 1 {
			return 0, false, false
		}
		if !validRegexCaptureName(pattern[at+3 : at+3+end]) {
			return 0, false, false
		}
		return at + 3 + end + 1, false, true
	case '(':
		end := regexConditionEnd(pattern, at+3)
		if end < 0 {
			return 0, false, false
		}
		return end + 1, false, true
	case '\'':
		end := strings.IndexByte(pattern[at+3:], '\'')
		if end < 1 {
			return 0, false, false
		}
		if !validRegexCaptureName(pattern[at+3 : at+3+end]) {
			return 0, false, false
		}
		return at + 3 + end + 1, false, true
	default:
		for i := at + 2; i < len(pattern); i++ {
			switch pattern[i] {
			case ':':
				if !validRegexInlineOptionText(pattern[at+2 : i]) {
					return 0, false, false
				}
				return i + 1, false, true
			case ')':
				if !validRegexInlineOptionText(pattern[at+2 : i]) {
					return 0, false, false
				}
				return i + 1, true, true
			case 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z', 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z', '-', '+':
			default:
				return 0, false, false
			}
		}
	}
	return 0, false, false
}

func validRegexInlineOptionText(option string) bool {
	if option == "" {
		return false
	}
	for _, r := range option {
		if r != '-' && r != '+' && !strings.ContainsRune("imnsxIMNSX", r) {
			return false
		}
	}
	return true
}

func validRegexGroupName(name string) bool {
	if name == "" {
		return false
	}
	if strings.IndexFunc(name, func(r rune) bool { return r == '-' }) >= 0 {
		return false
	}
	if allASCIIRegexDigits(name) {
		return validRegexNumericName(name, false)
	}
	first := true
	for _, r := range name {
		if !validRegexGroupRune(r) {
			return false
		}
		if first && r >= '0' && r <= '9' {
			return false
		}
		first = false
	}
	return true
}

func validRegexGroupRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.In(r, unicode.Mn, unicode.Pc) || r == '\u200c' || r == '\u200d'
}

func allASCIIRegexDigits(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return true
}

func validRegexCaptureName(name string) bool {
	if strings.HasPrefix(name, "-") {
		return validRegexReferenceName(name[1:])
	}
	if separator := strings.IndexByte(name, '-'); separator >= 0 {
		return validRegexCaptureNamePart(name[:separator]) && validRegexReferenceName(name[separator+1:])
	}
	return validRegexCaptureNamePart(name)
}

func validRegexCaptureNamePart(name string) bool {
	if name == "" {
		return false
	}
	if allASCIIRegexDigits(name) {
		return validRegexNumericName(name, true)
	}
	if name[0] >= '0' && name[0] <= '9' {
		return false
	}
	return validRegexGroupName(name)
}

func validRegexNumericName(name string, capture bool) bool {
	if name == "0" {
		return !capture
	}
	if name[0] == '0' {
		return false
	}
	value, err := strconv.ParseUint(name, 10, 32)
	return err == nil && value <= math.MaxInt32
}

func regexInlineOptionsInfo(pattern string, at int) (string, bool, bool) {
	if at+2 >= len(pattern) || pattern[at+1] != '?' {
		return "", false, false
	}
	end := at + 2
	for end < len(pattern) && pattern[end] != ':' && pattern[end] != ')' {
		end++
	}
	if end == len(pattern) {
		return "", false, false
	}
	option := pattern[at+2 : end]
	if option == "" || strings.ContainsAny(option, "<='#") || strings.IndexFunc(option, func(r rune) bool {
		return !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r == '-' || r == '+')
	}) >= 0 {
		return "", false, false
	}
	if !validRegexInlineOptionText(option) {
		return "", false, false
	}
	return option, pattern[end] == ':', true
}

func regexOptionXState(option string, current bool) (bool, bool) {
	enabled, changes, setEnabled := current, false, true
	for _, r := range option {
		if r == '-' {
			setEnabled = false
		} else if r == '+' {
			setEnabled = true
		} else if r == 'x' || r == 'X' {
			changes = true
			enabled = setEnabled
		}
	}
	return enabled, changes
}

func regexOptionNState(option string, current bool) (bool, bool) {
	enabled, changes, setEnabled := current, false, true
	for _, r := range option {
		if r == '-' {
			setEnabled = false
		} else if r == '+' {
			setEnabled = true
		} else if r == 'n' || r == 'N' {
			changes = true
			enabled = setEnabled
		}
	}
	return enabled, changes
}

func regexConditionEnd(pattern string, start int) int {
	class := false
	escaped := false
	depth := 0
	for i := start; i < len(pattern); i++ {
		if escaped {
			escaped = false
			continue
		}
		if pattern[i] == '\\' {
			escaped = true
			continue
		}
		switch pattern[i] {
		case '(':
			if !class {
				depth++
			}
		case '[':
			class = true
		case ']':
			class = false
		case ')':
			if !class {
				if depth == 0 {
					return i
				}
				depth--
			}
		}
	}
	return -1
}

func consumeRegexEscape(pattern string, at int) (int, bool) {
	if at >= len(pattern) {
		return 0, false
	}
	c := pattern[at]
	if c >= '0' && c <= '9' {
		for at < len(pattern) && pattern[at] >= '0' && pattern[at] <= '9' {
			at++
		}
		return at, true
	}
	switch c {
	case 'a', 'b', 'e', 'f', 'n', 'r', 't', 'v', 'A', 'B', 'D', 'G', 'd', 'p', 'P', 's', 'S', 'w', 'W', 'z', 'Z':
		if c == 'p' || c == 'P' {
			if at+1 >= len(pattern) || pattern[at+1] != '{' {
				return 0, false
			}
			end := strings.IndexByte(pattern[at+2:], '}')
			if end < 1 {
				return 0, false
			}
			if !validRegexUnicodeProperty(pattern[at+2 : at+2+end]) {
				return 0, false
			}
			return at + 2 + end + 1, true
		}
		return at + 1, true
	case 'c':
		if at+1 >= len(pattern) || !validRegexControlChar(pattern[at+1]) {
			return 0, false
		}
		return at + 2, true
	case 'x':
		if at+2 >= len(pattern) || !isHex(pattern[at+1]) || !isHex(pattern[at+2]) {
			return 0, false
		}
		return at + 3, true
	case 'u':
		if at+4 >= len(pattern) || !isHex(pattern[at+1]) || !isHex(pattern[at+2]) || !isHex(pattern[at+3]) || !isHex(pattern[at+4]) {
			return 0, false
		}
		return at + 5, true
	case 'k':
		if at+1 >= len(pattern) || (pattern[at+1] != '<' && pattern[at+1] != '\'') {
			return 0, false
		}
		endChar := byte('>')
		if pattern[at+1] == '\'' {
			endChar = '\''
		}
		end := strings.IndexByte(pattern[at+2:], endChar)
		if end < 1 {
			return 0, false
		}
		if !validRegexGroupName(pattern[at+2 : at+2+end]) {
			return 0, false
		}
		return at + 2 + end + 1, true
	default:
		r, size := utf8.DecodeRuneInString(pattern[at:])
		if invalidRegexEscapeRune(r) {
			return 0, false
		}
		return at + size, true
	}
}

func validRegexUnicodeProperty(property string) bool {
	if property == "" {
		return false
	}
	for _, r := range property {
		if r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-' {
			continue
		}
		return false
	}
	if len(property) == 1 {
		return strings.ContainsRune("LMNPSZC", rune(property[0]))
	}
	if len(property) == 2 {
		return strings.Contains("Lu Ll Lt Lm Lo Mc Me Mn Nd Nl No Pc Pd Ps Pe Pi Pf Po Sm Sc Sk So Zs Zl Zp Cc Cf Cs Co Cn", property)
	}
	return regexUnicodePropertyNames[property]
}

var regexUnicodePropertyNames = map[string]bool{
	"IsAlphabeticPresentationForms": true, "IsArrows": true,
	"IsArabic": true, "IsArabicPresentationForms-A": true, "IsArabicPresentationForms-B": true,
	"IsArmenian": true, "IsBasicLatin": true, "IsBengali": true,
	"IsBlockElements": true, "IsBopomofo": true, "IsBopomofoExtended": true, "IsBoxDrawing": true, "IsBraillePatterns": true, "IsBuhid": true,
	"IsCJKCompatibility": true, "IsCJKCompatibilityForms": true, "IsCJKCompatibilityIdeographs": true,
	"IsCJKRadicalsSupplement": true, "IsCJKSymbolsandPunctuation": true, "IsCJKUnifiedIdeographs": true,
	"IsCJKUnifiedIdeographsExtensionA": true, "IsCherokee": true, "IsCyrillic": true, "IsCyrillicSupplement": true,
	"IsCombiningDiacriticalMarks":           true,
	"IsCombiningDiacriticalMarksforSymbols": true, "IsCombiningHalfMarks": true, "IsCombiningMarksforSymbols": true, "IsControlPictures": true,
	"IsCurrencySymbols": true, "IsDevanagari": true, "IsDingbats": true,
	"IsEnclosedAlphanumerics": true, "IsEnclosedCJKLettersandMonths": true, "IsEthiopic": true,
	"IsGeneralPunctuation": true, "IsGeometricShapes": true, "IsGeorgian": true, "IsGreek": true, "IsGreekandCoptic": true,
	"IsGreekExtended": true, "IsGujarati": true, "IsGurmukhi": true, "IsHalfwidthandFullwidthForms": true,
	"IsHangulCompatibilityJamo": true, "IsHangulJamo": true, "IsHangulSyllables": true,
	"IsHanunoo": true, "IsHebrew": true, "IsHighPrivateUseSurrogates": true, "IsHighSurrogates": true, "IsHiragana": true,
	"IsIPAExtensions": true, "IsIdeographicDescriptionCharacters": true, "IsKanbun": true, "IsKangxiRadicals": true, "IsKannada": true, "IsKatakana": true, "IsKatakanaPhoneticExtensions": true, "IsKhmer": true,
	"IsKhmerSymbols": true, "IsLao": true, "IsLatin-1Supplement": true, "IsLatinExtended-A": true,
	"IsLatinExtended-B":         true,
	"IsLatinExtendedAdditional": true, "IsLetterlikeSymbols": true, "IsLimbu": true,
	"IsLowSurrogates": true, "IsMongolian": true,
	"IsMalayalam": true, "IsMathematicalOperators": true, "IsMiscellaneousMathematicalSymbols-A": true,
	"IsMiscellaneousMathematicalSymbols-B": true, "IsMiscellaneousSymbols": true, "IsMiscellaneousSymbolsandArrows": true, "IsMiscellaneousTechnical": true,
	"IsMyanmar":     true,
	"IsNumberForms": true, "IsOgham": true, "IsOpticalCharacterRecognition": true,
	"IsOriya": true, "IsPhoneticExtensions": true, "IsPrivateUse": true, "IsPrivateUseArea": true, "IsRunic": true, "IsSinhala": true,
	"IsSmallFormVariants": true, "IsSpacingModifierLetters": true, "IsSpecials": true, "IsSuperscriptsandSubscripts": true,
	"IsSupplementalArrows-A": true, "IsSupplementalArrows-B": true, "IsSupplementalMathematicalOperators": true,
	"IsSyriac": true, "IsTagalog": true, "IsTagbanwa": true, "IsTaiLe": true, "IsTamil": true, "IsTelugu": true,
	"IsThaana": true, "IsThai": true, "IsTibetan": true, "IsUnifiedCanadianAboriginalSyllabics": true,
	"IsVariationSelectors": true, "IsYiRadicals": true, "IsYijingHexagramSymbols": true, "IsYiSyllables": true,
}

func validRegexControlChar(value byte) bool {
	return value >= 'A' && value <= 'Z' || value >= 'a' && value <= 'z' || value >= '@' && value <= '_'
}

func invalidRegexEscapeRune(value rune) bool {
	if value > 0xffff {
		return false
	}
	return unicode.IsLetter(value) || unicode.IsDigit(value) || unicode.In(value, unicode.Mn, unicode.Pc) || value == '\u200c' || value == '\u200d'
}

func regexQuantifier(pattern string, at int) (next int, valid, definite bool) {
	end := strings.IndexByte(pattern[at+1:], '}')
	if end < 0 {
		return at + 1, false, false
	}
	end += at + 1
	body := pattern[at+1 : end]
	if body == "" {
		return at + 1, false, false
	}
	comma := strings.IndexByte(body, ',')
	left, right := body, ""
	if comma >= 0 {
		left, right = body[:comma], body[comma+1:]
	}
	if left == "" && comma < 0 || right != "" && !allDigits(right) || !allDigits(left) {
		return at + 1, false, false
	}
	if comma >= 0 && left == "" {
		return end + 1, false, false
	}
	leftValue, leftErr := strconv.ParseUint(left, 10, 32)
	if leftErr != nil {
		return end + 1, false, true
	}
	if comma < 0 {
		return end + 1, leftValue <= math.MaxInt32, true
	}
	if right == "" {
		return end + 1, leftValue <= math.MaxInt32, true
	}
	rightValue, rightErr := strconv.ParseUint(right, 10, 32)
	if rightErr != nil || rightValue > math.MaxInt32 || leftValue > rightValue {
		return end + 1, false, true
	}
	return end + 1, true, true
}

func allDigits(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return true
}

func isHex(value byte) bool {
	return value >= '0' && value <= '9' || value >= 'a' && value <= 'f' || value >= 'A' && value <= 'F'
}
