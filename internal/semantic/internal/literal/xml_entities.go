package literal

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

func xmlTextValid(value string, entities map[string]bool) bool {
	for _, r := range value {
		if r == '\x00' || r == '\ufffe' || r == '\uffff' || r < 0x20 && r != '\t' && r != '\n' && r != '\r' {
			return false
		}
	}
	for offset := 0; offset < len(value); {
		index := strings.IndexByte(value[offset:], '&')
		if index < 0 {
			return true
		}
		offset += index
		end := strings.IndexByte(value[offset+1:], ';')
		if end < 1 {
			return false
		}
		end += offset + 1
		name := value[offset+1 : end]
		if !entities[name] && !entities["*"] && !xmlCharacterReference(name) {
			return false
		}
		offset = end + 1
	}
	return true
}

func xmlAttributeTextValid(value string, entities map[string]bool) bool {
	if !xmlTextValid(value, entities) {
		return false
	}
	for offset := 0; offset < len(value); {
		index := strings.IndexByte(value[offset:], '&')
		if index < 0 {
			break
		}
		offset += index
		end := strings.IndexByte(value[offset+1:], ';')
		if end < 1 {
			return false
		}
		end += offset + 1
		if entities["@external:"+value[offset+1:end]] {
			return false
		}
		offset = end + 1
	}
	return true
}

func xmlCDATAValid(value string) bool {
	for _, r := range value {
		if r == '\x00' || r == '\ufffe' || r == '\uffff' || r < 0x20 && r != '\t' && r != '\n' && r != '\r' {
			return false
		}
	}
	return true
}

func xmlCharacterReference(value string) bool {
	base, digits := 10, value
	if strings.HasPrefix(digits, "#x") || strings.HasPrefix(digits, "#X") {
		base, digits = 16, digits[2:]
	} else if strings.HasPrefix(digits, "#") {
		digits = digits[1:]
	} else {
		return false
	}
	if digits == "" {
		return false
	}
	_, err := strconv.ParseUint(digits, base, 32)
	return err == nil
}

func xmlRuntimeSpecificCharacterReference(value string) bool {
	for offset := 0; offset < len(value); {
		index := strings.Index(value[offset:], "&#")
		if index < 0 {
			return false
		}
		offset += index + 1
		end := strings.IndexByte(value[offset+1:], ';')
		if end < 0 {
			return false
		}
		end += offset + 1
		name := value[offset:end]
		if xmlCharacterReference(name) {
			base, digits := 10, name[1:]
			if strings.HasPrefix(digits, "x") || strings.HasPrefix(digits, "X") {
				base, digits = 16, digits[1:]
			}
			parsed, err := strconv.ParseUint(digits, base, 32)
			if err == nil && (parsed > 0x10ffff || parsed >= 0xd800 && parsed <= 0xdfff) {
				return true
			}
		}
		offset = end + 1
	}
	return false
}

func xmlCollectEntityDeclarations(entities map[string]bool, value string) bool {
	for offset := 0; offset < len(value); {
		if strings.HasPrefix(value[offset:], "<!--") {
			end := strings.Index(value[offset+4:], "-->")
			if end < 0 {
				return false
			}
			comment := value[offset+4 : offset+4+end]
			if !xmlCDATAValid(comment) || strings.Contains(comment, "--") || strings.HasSuffix(comment, "-") {
				return false
			}
			offset += end + 7
			continue
		}
		if strings.HasPrefix(value[offset:], "<?") {
			end := strings.Index(value[offset+2:], "?>")
			if end < 0 || !xmlCDATAValid(value[offset+2:offset+2+end]) {
				return false
			}
			offset += end + 4
			continue
		}
		if value[offset] == '\'' || value[offset] == '"' {
			quote := value[offset]
			offset++
			for offset < len(value) && value[offset] != quote {
				offset++
			}
			if offset < len(value) {
				offset++
			}
			continue
		}
		if value[offset] == '%' {
			_, end, ok := xmlParameterReference(value, offset)
			if !ok {
				return false
			}
			entities["*"] = true
			offset = end
			continue
		}
		if !strings.HasPrefix(value[offset:], "<!ENTITY") {
			offset++
			continue
		}
		offset += len("<!ENTITY")
		space := offset
		for offset < len(value) && strings.ContainsRune(" \t\r\n", rune(value[offset])) {
			offset++
		}
		if offset == space {
			return false
		}
		parameter := false
		if offset < len(value) && value[offset] == '%' {
			parameter = true
			offset++
			space = offset
			for offset < len(value) && strings.ContainsRune(" \t\r\n", rune(value[offset])) {
				offset++
			}
			if offset == space {
				return false
			}
		}
		start := offset
		for offset < len(value) {
			r, size := utf8.DecodeRuneInString(value[offset:])
			if !xmlNameChar(r) {
				break
			}
			offset += size
		}
		name := value[start:offset]
		if !xmlNameValid(name) || strings.ContainsRune(name, ':') {
			return false
		}
		space = offset
		offset = xmlEntitySpace(value, offset)
		if offset == space {
			return false
		}
		if parameter && xmlParameterEntityMayDeclare(value, offset) {
			entities["*"] = true
		}
		end, unparsed, external, ok := xmlEntityTail(value, offset, parameter)
		if !ok {
			return false
		}
		if value[offset] == '\'' || value[offset] == '"' {
			quoteEnd, quoteOK := xmlEntityQuote(value, offset)
			if !quoteOK || !xmlEntityValueReferencesValid(value[offset+1:quoteEnd-1]) {
				return false
			}
		}
		if !parameter && !unparsed {
			entities[name] = true
			if external {
				entities["@external:"+name] = true
			}
		}
		offset = end
	}
	return true
}

func xmlParameterReference(value string, offset int) (string, int, bool) {
	if offset >= len(value) || value[offset] != '%' {
		return "", 0, false
	}
	start := offset + 1
	end := start
	for end < len(value) {
		r, size := utf8.DecodeRuneInString(value[end:])
		if !xmlNameChar(r) {
			break
		}
		end += size
	}
	name := value[start:end]
	if !xmlNameValid(name) || strings.ContainsRune(name, ':') || end >= len(value) || value[end] != ';' {
		return "", 0, false
	}
	return name, end + 1, true
}

func xmlEntityValueReferencesValid(value string) bool {
	if !xmlCDATAValid(value) {
		return false
	}
	for offset := 0; offset < len(value); {
		percent := strings.IndexByte(value[offset:], '%')
		ampersand := strings.IndexByte(value[offset:], '&')
		if percent < 0 && ampersand < 0 {
			return true
		}
		if percent >= 0 && (ampersand < 0 || percent < ampersand) {
			offset += percent
			_, end, ok := xmlParameterReference(value, offset)
			if !ok {
				return false
			}
			offset = end
			continue
		}
		offset += ampersand
		end := strings.IndexByte(value[offset+1:], ';')
		if end < 1 {
			return false
		}
		end += offset + 1
		name := value[offset+1 : end]
		if !xmlCharacterReference(name) && (!xmlNameValid(name) || strings.ContainsRune(name, ':')) {
			return false
		}
		offset = end + 1
	}
	return true
}

func xmlEntityTail(value string, at int, parameter bool) (int, bool, bool, bool) {
	if at >= len(value) {
		return 0, false, false, false
	}
	if value[at] == '\'' || value[at] == '"' {
		end, ok := xmlEntityQuote(value, at)
		if !ok || xmlEntitySpace(value, end) >= len(value) || value[xmlEntitySpace(value, end)] != '>' {
			return 0, false, false, false
		}
		return xmlEntitySpace(value, end) + 1, false, false, true
	}
	word, next := xmlEntityWord(value, at)
	if word != "SYSTEM" && word != "PUBLIC" {
		return 0, false, false, false
	}
	space := xmlEntitySpace(value, next)
	if space == next {
		return 0, false, false, false
	}
	end, ok := xmlEntityQuote(value, space)
	if !ok {
		return 0, false, false, false
	}
	if word == "PUBLIC" {
		space = xmlEntitySpace(value, end)
		if space == end {
			return 0, false, false, false
		}
		end, ok = xmlEntityQuote(value, space)
		if !ok {
			return 0, false, false, false
		}
	}
	space = xmlEntitySpace(value, end)
	if space < len(value) && value[space] == '>' {
		return space + 1, false, true, true
	}
	if parameter {
		return 0, false, false, false
	}
	ndata, next := xmlEntityWord(value, space)
	if ndata != "NDATA" || next == space {
		return 0, false, false, false
	}
	nameStart := xmlEntitySpace(value, next)
	if nameStart == next {
		return 0, false, false, false
	}
	name, next := xmlEntityWord(value, nameStart)
	end = xmlEntitySpace(value, next)
	return end + 1, true, false, xmlNameValid(name) && !strings.ContainsRune(name, ':') && end < len(value) && value[end] == '>'
}

func xmlParameterEntityMayDeclare(value string, at int) bool {
	if at >= len(value) || value[at] != '\'' && value[at] != '"' {
		return true
	}
	end, ok := xmlEntityQuote(value, at)
	return !ok || strings.Contains(value[at+1:end-1], "<!ENTITY") || strings.ContainsRune(value[at+1:end-1], '%')
}

func xmlEntitySpace(value string, at int) int {
	for at < len(value) && strings.ContainsRune(" \t\r\n", rune(value[at])) {
		at++
	}
	return at
}

func xmlEntityQuote(value string, at int) (int, bool) {
	if at >= len(value) || value[at] != '\'' && value[at] != '"' {
		return 0, false
	}
	if end := strings.IndexByte(value[at+1:], value[at]); end >= 0 {
		return at + end + 2, true
	}
	return 0, false
}

func xmlEntityWord(value string, at int) (string, int) {
	start := at
	for at < len(value) {
		r, size := utf8.DecodeRuneInString(value[at:])
		if !xmlNameChar(r) {
			break
		}
		at += size
	}
	return value[start:at], at
}

func xmlDTDNamespaceUncertain(value string) bool {
	return strings.Contains(value, "<!ATTLIST") || strings.Contains(value, "%") || strings.Contains(value, "SYSTEM") || strings.Contains(value, "PUBLIC")
}
