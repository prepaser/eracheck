package literal

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

// This scanner validates XML structure without imposing encoding/xml's
// narrower document model on the .NET XmlDocument parser.
type xmlValidity uint8

const (
	xmlInvalid xmlValidity = iota
	xmlValid
	xmlUnknown
)

func xmlDocumentValidity(value string) xmlValidity {
	uncertainSpace := false
	if xmlDocumentInvalid(value, &uncertainSpace) {
		return xmlInvalid
	}
	if uncertainSpace {
		return xmlUnknown
	}
	if !xmlDeclarationEncodingKnown(value) {
		return xmlUnknown
	}
	if strings.Contains(value, "<!DOCTYPE") && !xmlSafeLiteralDTD(value) {
		return xmlUnknown
	}
	if xmlRuntimeSpecificCharacterReference(value) {
		return xmlUnknown
	}
	return xmlValid
}

func XMLDocumentValid(value string) bool {
	return xmlDocumentValidity(value) == xmlValid
}

func xmlSafeLiteralDTD(document string) bool {
	start := xmlDocumentDoctypeOffset(document)
	if start < 0 {
		return true
	}
	end, ok := xmlDoctypeEnd(document, start+2)
	if !ok {
		return false
	}
	dtd := document[start : end+1]
	open := strings.IndexByte(dtd, '[')
	if open < 0 {
		return xmlSafeDoctypeHeader(dtd, -1)
	}
	close := strings.LastIndexByte(dtd, ']')
	if close <= open {
		return false
	}
	if !xmlSafeDoctypeHeader(dtd, open) || trimXMLSpace(dtd[close+1:]) != ">" {
		return false
	}
	if xmlEntityReferenceCount(document[end+1:]) > 4096 {
		return false
	}
	return xmlSafeLiteralSubset(dtd[open+1 : close])
}

func xmlDocumentDoctypeOffset(document string) int {
	for offset := 0; offset < len(document); {
		start := strings.IndexByte(document[offset:], '<')
		if start < 0 {
			return -1
		}
		start += offset
		switch {
		case strings.HasPrefix(document[start:], "<!--"):
			end := strings.Index(document[start+4:], "-->")
			if end < 0 {
				return -1
			}
			offset = start + end + 7
		case strings.HasPrefix(document[start:], "<?"):
			end := strings.Index(document[start+2:], "?>")
			if end < 0 {
				return -1
			}
			offset = start + end + 4
		case strings.HasPrefix(document[start:], "<!DOCTYPE"):
			return start
		default:
			end, ok := xmlTagEnd(document, start+1)
			if !ok {
				return -1
			}
			offset = end + 1
		}
	}
	return -1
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

func xmlSafeDoctypeHeader(dtd string, subsetStart int) bool {
	name, ok := xmlDoctypeName(dtd)
	if !ok {
		return false
	}
	nameStart := strings.Index(dtd, name)
	if nameStart < 0 {
		return false
	}
	nameEnd := nameStart + len(name)
	end := len(dtd) - 1
	if subsetStart >= 0 {
		end = subsetStart
	}
	return trimXMLSpace(dtd[nameEnd:end]) == ""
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
		for offset < len(subset) && xmlNameChar(rune(subset[offset])) {
			offset++
		}
		if nameStart == offset || !xmlNameValid(subset[nameStart:offset]) {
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
		if len(entityValue) > 256 || valueBytes > 4096 || !xmlCDATAValid(entityValue) || strings.ContainsAny(entityValue, "<&>%") {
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
	if !XMLDocumentValid(document) || !utf8.ValidString(xpath) || strings.ContainsRune(xpath, ':') || XPathInvalid(xpath) {
		return XMLSelectionUnknown
	}
	xpath = strings.Trim(xpath, " \t\r\n")
	root := xmlLiteralDocumentRoot(document)
	if root == "" {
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
		if !ok || prefix != "/"+root || !xmlNameValid(attribute) {
			return XMLSelectionUnknown
		}
		if xmlLiteralDocumentRootHasAttribute(document, attribute) {
			return XMLSelectionNonEmpty
		}
		return XMLSelectionEmpty
	}
	if strings.Contains(xpath[1:], "/") {
		return XMLSelectionUnknown
	}
	if xmlNameValid(strings.TrimPrefix(xpath, "/")) {
		return XMLSelectionEmpty
	}
	return XMLSelectionUnknown
}

func xmlLiteralDocumentRoot(document string) string {
	for offset := 0; offset < len(document); {
		start := strings.IndexByte(document[offset:], '<')
		if start < 0 {
			return ""
		}
		start += offset
		switch {
		case strings.HasPrefix(document[start:], "<?"):
			end := strings.Index(document[start+2:], "?>")
			if end < 0 {
				return ""
			}
			offset = start + end + 4
		case strings.HasPrefix(document[start:], "<!--"):
			end := strings.Index(document[start+4:], "-->")
			if end < 0 {
				return ""
			}
			offset = start + end + 7
		case strings.HasPrefix(document[start:], "<!DOCTYPE"):
			return ""
		default:
			end, ok := xmlTagEnd(document, start+1)
			if !ok {
				return ""
			}
			name, _, ok := xmlElementName(document, start+1, end, false)
			if !ok || strings.ContainsRune(name, ':') {
				return ""
			}
			return name
		}
	}
	return ""
}

func xmlLiteralDocumentRootHasAttribute(document, attribute string) bool {
	root := xmlLiteralDocumentRoot(document)
	if root == "" {
		return false
	}
	start := strings.Index(document, "<"+root)
	if start < 0 {
		return false
	}
	end, ok := xmlTagEnd(document, start+1)
	if !ok {
		return false
	}
	_, nameEnd, ok := xmlElementName(document, start+1, end, false)
	if !ok {
		return false
	}
	source := strings.TrimSpace(document[nameEnd:end])
	if strings.HasSuffix(source, "/") {
		source = strings.TrimSpace(source[:len(source)-1])
	}
	for len(source) > 0 {
		nameEnd := 0
		for nameEnd < len(source) && !strings.ContainsRune(" \t\r\n=", rune(source[nameEnd])) {
			nameEnd++
		}
		if nameEnd == 0 {
			return false
		}
		name := source[:nameEnd]
		source = strings.TrimLeft(source[nameEnd:], " \t\r\n")
		if len(source) == 0 || source[0] != '=' {
			return false
		}
		source = strings.TrimLeft(source[1:], " \t\r\n")
		if len(source) == 0 || source[0] != '\'' && source[0] != '"' {
			return false
		}
		quote := source[0]
		valueEnd := strings.IndexByte(source[1:], quote)
		if valueEnd < 0 {
			return false
		}
		if name == attribute {
			return true
		}
		source = strings.TrimLeft(source[valueEnd+2:], " \t\r\n")
	}
	return false
}

func XMLDocumentInvalid(value string) bool {
	return xmlDocumentInvalid(value, nil)
}

func xmlDocumentInvalid(value string, uncertainSpace *bool) bool {
	if trimXMLSpace(value) == "" {
		return true
	}
	stack := make([]xmlElementFrame, 0, 4)
	entities := map[string]bool{"amp": true, "apos": true, "gt": true, "lt": true, "quot": true}
	namespaceDefaults := xmlNamespaceScope{"xml": true, "xmlns": true}
	namespaceURIDefaults := xmlNamespaceURIScope{"xml": xmlNamespaceURI, "xmlns": xmlNamespaceDeclarationsURI}
	rootSeen, rootClosed, declarationSeen, doctypeSeen := false, false, false, false
	for i := 0; i < len(value); i++ {
		if value[i] != '<' {
			end := strings.IndexByte(value[i:], '<')
			if end < 0 {
				end = len(value) - i
			}
			text := value[i : i+end]
			if !xmlTextValid(text, entities) || strings.Contains(text, "]]>") {
				return true
			}
			if len(stack) == 0 && trimXMLSpace(text) != "" {
				return true
			}
			i += end - 1
			continue
		}
		if i+1 == len(value) {
			return true
		}
		switch {
		case strings.HasPrefix(value[i:], "<!--"):
			end := strings.Index(value[i+4:], "-->")
			if end < 0 {
				return true
			}
			comment := value[i+4 : i+4+end]
			if !xmlCDATAValid(comment) || strings.Contains(comment, "--") || strings.HasSuffix(comment, "-") {
				return true
			}
			i += 4 + end + 2
		case strings.HasPrefix(value[i:], "<![CDATA["):
			end := strings.Index(value[i+9:], "]]>")
			if end < 0 || len(stack) == 0 {
				return true
			}
			if !xmlCDATAValid(value[i+9 : i+9+end]) {
				return true
			}
			i += 9 + end + 2
		case strings.HasPrefix(value[i:], "<!DOCTYPE"):
			if rootSeen || doctypeSeen {
				return true
			}
			end, ok := xmlDoctypeEnd(value, i+2)
			if !ok {
				return true
			}
			dtd := value[i : end+1]
			_, nameOK := xmlDoctypeName(dtd)
			if !nameOK {
				return true
			}
			if !xmlCollectEntityDeclarations(entities, dtd) {
				return true
			}
			if xmlDTDNamespaceUncertain(dtd) {
				namespaceDefaults["*"] = true
			}
			doctypeSeen = true
			i = end
		case strings.HasPrefix(value[i:], "<?"):
			end := strings.Index(value[i+2:], "?>")
			if end < 1 {
				return true
			}
			instruction := value[i+2 : i+2+end]
			targetEnd := 0
			for targetEnd < len(instruction) && !strings.ContainsRune(" \t\r\n", rune(instruction[targetEnd])) {
				targetEnd++
			}
			if targetEnd == 0 || strings.ContainsRune(instruction[:targetEnd], ':') || !xmlNameValid(instruction[:targetEnd]) {
				return true
			}
			if strings.EqualFold(instruction[:targetEnd], "xml") {
				if instruction[:targetEnd] != "xml" || i != 0 || declarationSeen || rootSeen || targetEnd == len(instruction) || !xmlDeclarationValid(instruction[targetEnd:]) {
					return true
				}
				declarationSeen = true
			} else if !xmlCDATAValid(instruction) {
				return true
			}
			i += 2 + end + 1
		default:
			end, ok := xmlTagEnd(value, i+1)
			if !ok {
				return true
			}
			if i+1 < len(value) && (value[i+1] == '>' || value[i+1] == '<') {
				return true
			}
			closing := value[i+1] == '/'
			name, nameEnd, ok := xmlElementName(value, i+1, end, closing)
			if !ok {
				return true
			}
			if closing {
				if trimXMLSpace(value[nameEnd:end]) != "" || len(stack) == 0 || stack[len(stack)-1].name != name || !xmlQualifiedNameValid(name, stack[len(stack)-1].namespaces) {
					return true
				}
				stack = stack[:len(stack)-1]
				if len(stack) == 0 {
					rootClosed = true
				}
			} else {
				if len(stack) == 0 && rootClosed {
					return true
				}
				namespaces := namespaceDefaults.clone()
				namespaceURIs := namespaceURIDefaults.clone()
				if len(stack) > 0 {
					namespaces = stack[len(stack)-1].namespaces.clone()
					namespaceURIs = stack[len(stack)-1].namespaceURIs.clone()
				}
				if !xmlTagAttributesValid(value[nameEnd:end], entities, namespaces, namespaceURIs, uncertainSpace) || !xmlQualifiedNameValid(name, namespaces) {
					return true
				}
				rootSeen = true
				selfClosing := strings.HasSuffix(trimXMLSpace(value[nameEnd:end]), "/")
				if !selfClosing {
					stack = append(stack, xmlElementFrame{name: name, namespaces: namespaces, namespaceURIs: namespaceURIs})
				} else if len(stack) == 0 {
					rootClosed = true
				}
			}
			i = end
		}
	}
	return !rootSeen || len(stack) != 0
}

func xmlElementName(value string, start, end int, closing bool) (string, int, bool) {
	nameStart := start
	if closing {
		nameStart++
	}
	if nameStart >= end || value[nameStart] == ' ' || value[nameStart] == '\t' || value[nameStart] == '\r' || value[nameStart] == '\n' {
		return "", 0, false
	}
	nameEnd := nameStart
	for nameEnd < end {
		switch value[nameEnd] {
		case ' ', '\t', '\r', '\n', '/', '>':
			return value[nameStart:nameEnd], nameEnd, xmlNameValid(value[nameStart:nameEnd])
		}
		nameEnd++
	}
	return value[nameStart:nameEnd], nameEnd, xmlNameValid(value[nameStart:nameEnd])
}

type xmlNamespaceScope map[string]bool

type xmlNamespaceURIScope map[string]string

func (scope xmlNamespaceScope) clone() xmlNamespaceScope {
	copy := make(xmlNamespaceScope, len(scope))
	for name, declared := range scope {
		copy[name] = declared
	}
	return copy
}

func (scope xmlNamespaceURIScope) clone() xmlNamespaceURIScope {
	copy := make(xmlNamespaceURIScope, len(scope))
	for name, uri := range scope {
		copy[name] = uri
	}
	return copy
}

type xmlElementFrame struct {
	name          string
	namespaces    xmlNamespaceScope
	namespaceURIs xmlNamespaceURIScope
}

func trimXMLSpace(value string) string {
	return strings.Trim(value, " \t\r\n")
}

func trimXMLLeft(value string) string {
	return strings.TrimLeft(value, " \t\r\n")
}

func xmlNameValid(name string) bool {
	if name == "" {
		return false
	}
	for index, r := range name {
		if index == 0 {
			if !xmlNameStartRune(r) {
				return false
			}
			continue
		}
		if !xmlNameChar(r) {
			return false
		}
	}
	return true
}

func xmlQualifiedNameValid(name string, namespaces xmlNamespaceScope) bool {
	if !xmlNameValid(name) {
		return false
	}
	colon := strings.IndexByte(name, ':')
	if colon < 0 {
		return true
	}
	if colon == 0 || colon == len(name)-1 || strings.IndexByte(name[colon+1:], ':') >= 0 {
		return false
	}
	return namespaces[name[:colon]] || namespaces["*"]
}

func xmlTagAttributesValid(source string, entities map[string]bool, namespaces xmlNamespaceScope, namespaceURIs xmlNamespaceURIScope, uncertainSpace *bool) bool {
	trimmed := trimXMLSpace(source)
	if strings.HasSuffix(trimmed, "/") {
		if len(source) == 0 || source[len(source)-1] != '/' {
			return false
		}
		source = trimXMLSpace(trimmed[:len(trimmed)-1])
	} else {
		source = trimmed
	}
	type attribute struct {
		name, value string
	}
	attributes := make([]attribute, 0, 4)
	seen := make(map[string]bool)
	for len(source) > 0 {
		if source[0] == '/' {
			return false
		}
		nameEnd := 0
		for nameEnd < len(source) && !strings.ContainsRune(" \t\r\n=", rune(source[nameEnd])) {
			nameEnd++
		}
		if nameEnd == 0 || !xmlNameValid(source[:nameEnd]) {
			return false
		}
		name := source[:nameEnd]
		if seen[name] {
			return false
		}
		seen[name] = true
		source = trimXMLLeft(source[nameEnd:])
		if len(source) == 0 || source[0] != '=' {
			return false
		}
		source = trimXMLLeft(source[1:])
		if len(source) == 0 || source[0] != '\'' && source[0] != '"' {
			return false
		}
		quote := source[0]
		end := 1
		for end < len(source) && source[end] != quote {
			if source[end] == '<' || source[end] == '\x00' {
				return false
			}
			end++
		}
		if end == len(source) || !xmlAttributeTextValid(source[1:end], entities) {
			return false
		}
		attributes = append(attributes, attribute{name: name, value: source[1:end]})
		source = source[end+1:]
		if len(source) > 0 && !strings.ContainsRune(" \t\r\n", rune(source[0])) {
			return false
		}
		source = trimXMLLeft(source)
	}
	for _, attr := range attributes {
		switch {
		case attr.name == "xmlns":
			if xmlNamespaceValueReserved(attr.value) {
				return false
			}
			namespaces[""] = true
		case strings.HasPrefix(attr.name, "xmlns:"):
			prefix := attr.name[len("xmlns:"):]
			if !xmlNameValid(prefix) || strings.ContainsRune(prefix, ':') || prefix == "xmlns" {
				return false
			}
			if prefix == "xml" {
				if !xmlNamespaceValueMatches(attr.value) {
					return false
				}
			} else if attr.value == "" || xmlNamespaceValueReserved(attr.value) {
				return false
			}
			namespaces[prefix] = true
			if uri, known := xmlNamespaceValue(attr.value); known {
				namespaceURIs[prefix] = uri
			} else {
				delete(namespaceURIs, prefix)
			}
		}
	}
	seenExpanded := make(map[string]bool, len(attributes))
	for _, attr := range attributes {
		if attr.name == "xml:space" {
			space, known := xmlNamespaceValue(attr.value)
			if !known {
				if uncertainSpace != nil {
					*uncertainSpace = true
				}
			} else if space = trimXMLSpace(space); space != "default" && space != "preserve" {
				return false
			}
		}
		if attr.name == "xmlns" || strings.HasPrefix(attr.name, "xmlns:") {
			continue
		}
		if !xmlQualifiedNameValid(attr.name, namespaces) {
			return false
		}
		local := attr.name
		uri := ""
		if colon := strings.IndexByte(attr.name, ':'); colon >= 0 {
			local = attr.name[colon+1:]
			var known bool
			uri, known = namespaceURIs[attr.name[:colon]]
			if !known {
				continue
			}
		}
		key := uri + "\x00" + local
		if seenExpanded[key] {
			return false
		}
		seenExpanded[key] = true
	}
	return true
}

func xmlDeclarationValid(value string) bool {
	return xmlDeclarationValidity(value) != xmlInvalid
}

func xmlDeclarationValidity(value string) xmlValidity {
	value = trimXMLSpace(value)
	if value == "" {
		return xmlInvalid
	}
	attributes := make(map[string]string, 3)
	order := make([]string, 0, 3)
	for len(value) > 0 {
		value = trimXMLLeft(value)
		if value == "" {
			break
		}
		nameEnd := 0
		for nameEnd < len(value) && value[nameEnd] != '=' && !strings.ContainsRune(" \t\r\n", rune(value[nameEnd])) {
			nameEnd++
		}
		if nameEnd == 0 {
			return xmlInvalid
		}
		name := value[:nameEnd]
		value = trimXMLLeft(value[nameEnd:])
		if len(value) == 0 || value[0] != '=' {
			return xmlInvalid
		}
		value = trimXMLLeft(value[1:])
		if len(value) < 2 || value[0] != '\'' && value[0] != '"' {
			return xmlInvalid
		}
		quote := value[0]
		end := strings.IndexByte(value[1:], quote)
		if end < 0 {
			return xmlInvalid
		}
		text := value[1 : end+1]
		if _, exists := attributes[name]; exists {
			return xmlInvalid
		}
		attributes[name] = text
		order = append(order, name)
		value = value[end+2:]
		if len(value) > 0 && !strings.ContainsRune(" \t\r\n", rune(value[0])) {
			return xmlInvalid
		}
	}
	if len(order) == 0 || order[0] != "version" || len(order) > 3 {
		return xmlInvalid
	}
	if len(order) > 1 && order[1] != "encoding" && order[1] != "standalone" {
		return xmlInvalid
	}
	if len(order) > 2 && order[2] != "standalone" {
		return xmlInvalid
	}
	version := attributes["version"]
	if !strings.HasPrefix(version, "1.0") {
		return xmlInvalid
	}
	versionKnown := true
	for _, digit := range version[3:] {
		if digit < '0' || digit > '9' {
			versionKnown = false
			break
		}
	}
	if standalone, ok := attributes["standalone"]; ok && standalone != "yes" && standalone != "no" {
		return xmlInvalid
	}
	for name := range attributes {
		if name != "version" && name != "encoding" && name != "standalone" {
			return xmlInvalid
		}
	}
	if encoding, present := attributes["encoding"]; !versionKnown || present && !xmlEncodingValueKnown(encoding) {
		return xmlUnknown
	}
	return xmlValid
}

func xmlDeclarationEncodingKnown(value string) bool {
	if len(value) < 6 || !strings.HasPrefix(value, "<?xml") || !strings.ContainsRune(" \t\r\n", rune(value[5])) {
		return true
	}
	end := strings.Index(value[5:], "?>")
	return end >= 0 && xmlDeclarationValidity(value[5:end+5]) == xmlValid
}

func xmlEncodingValueKnown(value string) bool {
	for _, r := range value {
		if r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || strings.ContainsRune(" ._-/:+?", r) {
			continue
		}
		return false
	}
	return true
}

const xmlNamespaceURI = "http://www.w3.org/XML/1998/namespace"

const xmlNamespaceDeclarationsURI = "http://www.w3.org/2000/xmlns/"

func xmlNamespaceValueMatches(value string) bool {
	decoded, known := xmlNamespaceValue(value)
	return !known || decoded == xmlNamespaceURI
}

func xmlNamespaceValueReserved(value string) bool {
	decoded, known := xmlNamespaceValue(value)
	return known && decoded == xmlNamespaceDeclarationsURI
}

func xmlNamespaceValue(value string) (string, bool) {
	if !strings.ContainsRune(value, '&') {
		return value, true
	}
	var decoded strings.Builder
	for offset := 0; offset < len(value); {
		index := strings.IndexByte(value[offset:], '&')
		if index < 0 {
			decoded.WriteString(value[offset:])
			break
		}
		index += offset
		decoded.WriteString(value[offset:index])
		end := strings.IndexByte(value[index+1:], ';')
		if end < 1 {
			return "", false
		}
		end += index + 1
		name := value[index+1 : end]
		switch name {
		case "amp":
			decoded.WriteByte('&')
		case "apos":
			decoded.WriteByte('\'')
		case "gt":
			decoded.WriteByte('>')
		case "lt":
			decoded.WriteByte('<')
		case "quot":
			decoded.WriteByte('"')
		default:
			base, digits := 10, name
			if strings.HasPrefix(digits, "#x") || strings.HasPrefix(digits, "#X") {
				base, digits = 16, digits[2:]
			} else if strings.HasPrefix(digits, "#") {
				digits = digits[1:]
			} else {
				return "", false
			}
			parsed, err := strconv.ParseUint(digits, base, 32)
			if err != nil || parsed > 0x10ffff || parsed >= 0xd800 && parsed <= 0xdfff {
				return "", false
			}
			decoded.WriteRune(rune(parsed))
		}
		offset = end + 1
	}
	return decoded.String(), true
}
