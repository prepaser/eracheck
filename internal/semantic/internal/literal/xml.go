package literal

import (
	"strings"
	"unicode/utf8"

	"github.com/prepaser/eracheck/internal/proofkernel/xmlscan"
)

type xmlValidity uint8

const (
	xmlInvalid xmlValidity = iota
	xmlValid
	xmlUnknown
)

func xmlDocumentValidity(value string) xmlValidity {
	doc, ok := xmlscan.Scan(value)
	if !ok {
		return xmlInvalid
	}
	if doc.Uncertain || doc.Doctype != "" && !xmlSafeLiteralDTD(doc) {
		return xmlUnknown
	}
	return xmlValid
}

func XMLDocumentInvalid(value string) bool { return xmlscan.Invalid(value) }

func XMLDocumentValid(value string) bool {
	return xmlDocumentValidity(value) == xmlValid
}

func xmlSafeLiteralDTD(doc xmlscan.Document) bool {
	dtd := doc.Doctype
	open := strings.IndexByte(dtd, '[')
	if open < 0 {
		return xmlSafeDoctypeHeader(dtd, doc.DoctypeName, -1)
	}
	close := strings.LastIndexByte(dtd, ']')
	if close <= open {
		return false
	}
	if !xmlSafeDoctypeHeader(dtd, doc.DoctypeName, open) || strings.Trim(dtd[close+1:], " \t\r\n") != ">" {
		return false
	}
	if xmlEntityReferenceCount(doc.AfterDoctype) > 4096 {
		return false
	}
	return xmlSafeLiteralSubset(dtd[open+1 : close])
}

func xmlEntityReferenceCount(value string) int {
	count := 0
	for offset := 0; offset < len(value); {
		index := strings.IndexByte(value[offset:], '&')
		if index < 0 {
			break
		}
		offset += index + 1
		if offset < len(value) && value[offset] != '#' {
			count++
		}
	}
	return count
}

func xmlSafeDoctypeHeader(dtd, name string, subsetStart int) bool {
	nameStart := strings.Index(dtd, name)
	if nameStart < 0 {
		return false
	}
	nameEnd := nameStart + len(name)
	end := len(dtd) - 1
	if subsetStart >= 0 {
		end = subsetStart
	}
	return strings.Trim(dtd[nameEnd:end], " \t\r\n") == ""
}

func xmlSafeLiteralSubset(subset string) bool {
	entityCount, valueBytes := 0, 0
	for offset := 0; offset < len(subset); {
		for offset < len(subset) && strings.ContainsRune(" \t\r\n", rune(subset[offset])) {
			offset++
		}
		if offset == len(subset) {
			return true
		}
		if strings.HasPrefix(subset[offset:], "<!--") {
			end := strings.Index(subset[offset+4:], "-->")
			if end < 0 {
				return false
			}
			offset += end + 7
			continue
		}
		if !strings.HasPrefix(subset[offset:], "<!ENTITY") {
			return false
		}
		entityCount++
		if entityCount > 32 {
			return false
		}
		offset += len("<!ENTITY")
		for offset < len(subset) && strings.ContainsRune(" \t\r\n", rune(subset[offset])) {
			offset++
		}
		nameStart := offset
		for offset < len(subset) && xmlscan.NameChar(rune(subset[offset])) {
			offset++
		}
		if nameStart == offset || !xmlscan.ValidName(subset[nameStart:offset]) {
			return false
		}
		for offset < len(subset) && strings.ContainsRune(" \t\r\n", rune(subset[offset])) {
			offset++
		}
		if offset >= len(subset) || (subset[offset] != '\'' && subset[offset] != '"') {
			return false
		}
		quote := subset[offset]
		offset++
		valueStart := offset
		for offset < len(subset) && subset[offset] != quote {
			offset++
		}
		entityValue := subset[valueStart:offset]
		valueBytes += len(entityValue)
		if len(entityValue) > 256 || valueBytes > 4096 || !xmlscan.ValidCDATA(entityValue) || strings.ContainsAny(entityValue, "<&>%") {
			return false
		}
		offset++
		for offset < len(subset) && strings.ContainsRune(" \t\r\n", rune(subset[offset])) {
			offset++
		}
		if offset >= len(subset) || subset[offset] != '>' {
			return false
		}
		offset++
	}
	return true
}

type XMLSelection uint8

const (
	XMLSelectionUnknown XMLSelection = iota
	XMLSelectionEmpty
	XMLSelectionNonEmpty
)

func XMLPathSelection(document, xpath string) XMLSelection {
	doc, ok := xmlscan.Scan(document)
	if !ok || doc.Uncertain || doc.Doctype != "" || !utf8.ValidString(xpath) || strings.ContainsRune(xpath, ':') || XPathInvalid(xpath) {
		return XMLSelectionUnknown
	}
	xpath = strings.Trim(xpath, " \t\r\n")
	root := doc.Root
	if strings.ContainsRune(root, ':') {
		return XMLSelectionUnknown
	}
	if xpath == "/" || xpath == "/*" || xpath == "/"+root {
		return XMLSelectionNonEmpty
	}
	if !strings.HasPrefix(xpath, "/") || strings.HasPrefix(xpath, "/@") {
		return XMLSelectionUnknown
	}
	if strings.Contains(xpath, "/@") {
		prefix, attribute, ok := strings.Cut(xpath, "/@")
		if !ok || prefix != "/"+root || !xmlscan.ValidName(attribute) {
			return XMLSelectionUnknown
		}
		if doc.HasRootAttribute(attribute) {
			return XMLSelectionNonEmpty
		}
		return XMLSelectionEmpty
	}
	if strings.Contains(xpath[1:], "/") {
		return XMLSelectionUnknown
	}
	if xmlscan.ValidName(strings.TrimPrefix(xpath, "/")) {
		return XMLSelectionEmpty
	}
	return XMLSelectionUnknown
}
