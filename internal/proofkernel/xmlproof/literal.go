package xmlproof

import (
	"encoding/xml"
	"io"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// XMLLiteralValidity describes the result of the conservative literal XML
// validator. Unsupported DTD semantics remain unknown instead of becoming a
// positive load proof.
type XMLLiteralValidity uint8

const (
	XMLLiteralInvalid XMLLiteralValidity = iota
	XMLLiteralValid
	XMLLiteralUnknown
)

// ValidLiteralXMLDocument proves that value is accepted by the structural
// literal validator. It is intentionally separate from InvalidXMLDocument:
// a negative failure detector must not be used as a positive proof.
func ValidLiteralXMLDocument(value string) bool {
	return XMLDocumentValidity(value) == XMLLiteralValid
}

// XMLXPathSelectsNodes proves selection for a small namespace-free XPath subset.
func XMLXPathSelectsNodes(document, xpath string) bool {
	return xmlXPathSelectionCount(document, xpath) > 0
}

func XMLXPathSelectsSingleNode(document, xpath string) bool {
	return xmlXPathSelectionCount(document, xpath) == 1
}

func XMLXPathSelectsNonElement(document, xpath string) bool {
	if !ValidLiteralXMLDocument(document) || strings.Contains(document, "xmlns") {
		return false
	}
	xpath = trimXPathSpace(xpath)
	if xpath == "/" {
		return true
	}
	root := xmlLiteralRootName(document)
	if root == "" || xpath != "/"+root+"/text()" {
		return false
	}
	decoder := xml.NewDecoder(strings.NewReader(document))
	depth := 0
	textNodes := 0
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return textNodes == 1
		}
		if err != nil {
			return false
		}
		switch token := token.(type) {
		case xml.StartElement:
			depth++
		case xml.EndElement:
			depth--
		case xml.CharData:
			if depth == 1 && strings.TrimSpace(string(token)) != "" {
				textNodes++
			}
		}
	}
}

func xmlXPathSelectionCount(document, xpath string) int {
	if !ValidLiteralXMLDocument(document) || strings.Contains(document, "xmlns") {
		return -1
	}
	type element struct {
		name     string
		children []*element
	}
	root := &element{}
	stack := []*element{root}
	decoder := xml.NewDecoder(strings.NewReader(document))
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return -1
		}
		switch token := token.(type) {
		case xml.StartElement:
			if token.Name.Space != "" {
				return -1
			}
			child := &element{name: token.Name.Local}
			parent := stack[len(stack)-1]
			parent.children = append(parent.children, child)
			stack = append(stack, child)
		case xml.EndElement:
			stack = stack[:len(stack)-1]
		}
	}
	xpath = trimXPathSpace(xpath)
	if xpath == "/" {
		return 1
	}
	descendant := strings.HasPrefix(xpath, "//")
	if descendant {
		xpath = xpath[1:]
	}
	if !strings.HasPrefix(xpath, "/") {
		return -1
	}
	parts := strings.Split(xpath[1:], "/")
	if descendant && len(parts) != 1 {
		return -1
	}
	current := []*element{root}
	for _, part := range parts {
		first := strings.HasSuffix(part, "[1]")
		if first {
			part = strings.TrimSuffix(part, "[1]")
		}
		if part != "*" && (!xmlLiteralNameValid(part) || strings.Contains(part, ":")) {
			return -1
		}
		var next []*element
		var visit func(*element)
		visit = func(parent *element) {
			matched := false
			for _, child := range parent.children {
				if (part == "*" || child.name == part) && (!first || !matched) {
					next = append(next, child)
					matched = true
					if first && !descendant {
						break
					}
				}
				if descendant {
					visit(child)
				}
			}
		}
		for _, parent := range current {
			visit(parent)
		}
		current = next
	}
	return len(current)
}

func XMLSimpleName(name string) bool {
	if name == "" {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

func InvalidXMLAttributeName(name string) bool {
	if name == "" || strings.Count(name, ":") > 1 || strings.HasPrefix(name, ":") || strings.HasSuffix(name, ":") {
		return true
	}
	for _, c := range name {
		if !xmlNameChar(c) {
			return true
		}
	}
	return false
}

func XMLSimpleElement(document string) bool {
	return strings.HasPrefix(document, "<") && strings.HasSuffix(document, "/>") && XMLSimpleName(document[1:len(document)-2]) && ValidLiteralXMLDocument(document)
}

// XMLDocumentValidity classifies a literal without claiming unsupported DTD
// semantics are executable.
func XMLDocumentValidity(value string) XMLLiteralValidity {
	uncertainSpace := false
	if invalidXMLDocument(value, &uncertainSpace) {
		return XMLLiteralInvalid
	}
	if uncertainSpace {
		return XMLLiteralUnknown
	}
	if !xmlDeclarationEncodingKnown(value) {
		return XMLLiteralUnknown
	}
	// DTD declarations can change entity expansion and namespace bindings in
	// ways this compact scanner does not execute. They are structural inputs,
	// not positive load proofs.
	if strings.Contains(value, "<!DOCTYPE") {
		return XMLLiteralUnknown
	}
	if xmlRuntimeSpecificCharacterReference(value) {
		return XMLLiteralUnknown
	}
	return XMLLiteralValid
}

// InvalidXMLDocument reports definite XML document failures while leaving
// runtime-specific declaration semantics to XmlDocument.LoadXml.
func InvalidXMLDocument(value string) bool {
	return invalidXMLDocument(value, nil)
}

func invalidXMLDocument(value string, uncertainSpace *bool) bool {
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
			end, ok := xmlLiteralDoctypeEnd(value, i+2)
			if !ok {
				return true
			}
			dtd := value[i : end+1]
			_, nameOK := xmlLiteralDoctypeName(dtd)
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
			if targetEnd == 0 || strings.ContainsRune(instruction[:targetEnd], ':') || !xmlLiteralNameValid(instruction[:targetEnd]) {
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
			end, ok := xmlLiteralTagEnd(value, i+1)
			if !ok || value[i+1] == '>' || value[i+1] == '<' {
				return true
			}
			closing := value[i+1] == '/'
			name, nameEnd, ok := xmlLiteralElementName(value, i+1, end, closing)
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
				if !xmlLiteralTagAttributesValid(value[nameEnd:end], entities, namespaces, namespaceURIs, uncertainSpace) || !xmlQualifiedNameValid(name, namespaces) {
					return true
				}
				rootSeen = true
				if !strings.HasSuffix(trimXMLSpace(value[nameEnd:end]), "/") {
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

// XMLXPathSelectsDocumentRoot proves that a simple XPath selects the document root.
func XMLXPathSelectsDocumentRoot(document, xpath string) bool {
	if !ValidLiteralXMLDocument(document) || !XMLXPathCanSelectNodes(xpath) {
		return false
	}
	xpath = trimXPathSpace(xpath)
	if xpath == "/" || xpath == "/*" {
		return true
	}
	root := xmlLiteralRootName(document)
	return root != "" && xpath == "/"+root
}

// XMLXPathSelectsNoNodes proves that a simple absolute root selector cannot
// match the literal document. More complex paths remain unknown.
func XMLXPathSelectsNoNodes(document, xpath string) bool {
	if !ValidLiteralXMLDocument(document) || !XMLXPathCanSelectNodes(xpath) {
		return false
	}
	xpath = trimXPathSpace(xpath)
	if len(xpath) < 2 || xpath[0] != '/' || strings.Contains(xpath[1:], "/") {
		return false
	}
	name := xpath[1:]
	root := xmlLiteralRootName(document)
	return root != "" && xmlLiteralNameValid(name) && name != root
}

func xmlLiteralRootName(document string) string {
	for offset := 0; offset < len(document); {
		start := strings.IndexByte(document[offset:], '<')
		if start < 0 {
			return ""
		}
		start += offset
		switch {
		case strings.HasPrefix(document[start:], "<!--"):
			end := strings.Index(document[start+4:], "-->")
			if end < 0 {
				return ""
			}
			offset = start + end + 7
		case strings.HasPrefix(document[start:], "<?"):
			end := strings.Index(document[start+2:], "?>")
			if end < 0 {
				return ""
			}
			offset = start + end + 4
		case strings.HasPrefix(document[start:], "<!DOCTYPE"):
			end, ok := xmlLiteralDoctypeEnd(document, start+2)
			if !ok {
				return ""
			}
			offset = end + 1
		default:
			end, ok := xmlLiteralTagEnd(document, start+1)
			if !ok {
				return ""
			}
			name, nameEnd, ok := xmlLiteralElementName(document, start+1, end, false)
			if !ok || strings.ContainsRune(name, ':') || strings.Contains(document[nameEnd:end], "xmlns") {
				return ""
			}
			return name
		}
	}
	return ""
}

func xmlLiteralElementName(value string, start, end int, closing bool) (string, int, bool) {
	nameStart := start
	if closing {
		nameStart++
	}
	if nameStart >= end || strings.ContainsRune(" \t\r\n", rune(value[nameStart])) {
		return "", 0, false
	}
	nameEnd := nameStart
	for nameEnd < end {
		if strings.ContainsRune(" \t\r\n/>", rune(value[nameEnd])) {
			break
		}
		nameEnd++
	}
	name := value[nameStart:nameEnd]
	if name == "" {
		return "", 0, false
	}
	for index, r := range name {
		if index == 0 {
			if !xmlNameStartRune(r) {
				return "", 0, false
			}
			continue
		}
		if !xmlNameChar(r) {
			return "", 0, false
		}
	}
	return name, nameEnd, true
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

func xmlQualifiedNameValid(name string, namespaces xmlNamespaceScope) bool {
	if !xmlLiteralNameValid(name) {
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

func xmlLiteralTagAttributesValid(source string, entities map[string]bool, namespaces xmlNamespaceScope, namespaceURIs xmlNamespaceURIScope, uncertainSpace *bool) bool {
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
		if nameEnd == 0 || !xmlLiteralNameValid(source[:nameEnd]) {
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
			if !xmlLiteralNameValid(prefix) || strings.ContainsRune(prefix, ':') || prefix == "xmlns" {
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

func xmlLiteralNameValid(name string) bool {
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

func xmlDeclarationValid(value string) bool {
	return xmlDeclarationValidity(value) != XMLLiteralInvalid
}

func xmlDeclarationValidity(value string) XMLLiteralValidity {
	value = trimXMLSpace(value)
	if value == "" {
		return XMLLiteralInvalid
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
			return XMLLiteralInvalid
		}
		name := value[:nameEnd]
		value = trimXMLLeft(value[nameEnd:])
		if len(value) == 0 || value[0] != '=' {
			return XMLLiteralInvalid
		}
		value = trimXMLLeft(value[1:])
		if len(value) < 2 || value[0] != '\'' && value[0] != '"' {
			return XMLLiteralInvalid
		}
		quote := value[0]
		end := strings.IndexByte(value[1:], quote)
		if end < 0 {
			return XMLLiteralInvalid
		}
		text := value[1 : end+1]
		if _, exists := attributes[name]; exists {
			return XMLLiteralInvalid
		}
		attributes[name] = text
		order = append(order, name)
		value = value[end+2:]
		if len(value) > 0 && !strings.ContainsRune(" \t\r\n", rune(value[0])) {
			return XMLLiteralInvalid
		}
	}
	if len(order) == 0 || order[0] != "version" || len(order) > 3 {
		return XMLLiteralInvalid
	}
	if len(order) > 1 && order[1] != "encoding" && order[1] != "standalone" {
		return XMLLiteralInvalid
	}
	if len(order) > 2 && order[2] != "standalone" {
		return XMLLiteralInvalid
	}
	version := attributes["version"]
	if !strings.HasPrefix(version, "1.0") {
		return XMLLiteralInvalid
	}
	versionKnown := true
	for _, digit := range version[3:] {
		if digit < '0' || digit > '9' {
			versionKnown = false
			break
		}
	}
	if standalone, ok := attributes["standalone"]; ok && standalone != "yes" && standalone != "no" {
		return XMLLiteralInvalid
	}
	for name := range attributes {
		if name != "version" && name != "encoding" && name != "standalone" {
			return XMLLiteralInvalid
		}
	}
	if encoding, present := attributes["encoding"]; !versionKnown || present && !xmlEncodingValueKnown(encoding) {
		return XMLLiteralUnknown
	}
	return XMLLiteralValid
}

func xmlDeclarationEncodingKnown(value string) bool {
	if len(value) < 6 || !strings.HasPrefix(value, "<?xml") || !strings.ContainsRune(" \t\r\n", rune(value[5])) {
		return true
	}
	end := strings.Index(value[5:], "?>")
	return end >= 0 && xmlDeclarationValidity(value[5:end+5]) == XMLLiteralValid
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

func xmlTextValid(value string, entities map[string]bool) bool {
	if !xmlCDATAValid(value) {
		return false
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
		name := value[offset+1 : end]
		if entities["@external:"+name] {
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
			_, end, ok := xmlLiteralParameterReference(value, offset)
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
			if !xmlLiteralNameChar(r) {
				break
			}
			offset += size
		}
		name := value[start:offset]
		if !xmlLiteralNameValid(name) || strings.ContainsRune(name, ':') {
			return false
		}
		space = offset
		offset = xmlLiteralEntitySpace(value, offset)
		if offset == space {
			return false
		}
		if parameter && xmlLiteralParameterEntityMayDeclare(value, offset) {
			entities["*"] = true
		}
		end, unparsed, external, ok := xmlLiteralEntityTail(value, offset, parameter)
		if !ok {
			return false
		}
		if value[offset] == '\'' || value[offset] == '"' {
			quoteEnd, quoteOK := xmlLiteralEntityQuote(value, offset)
			if !quoteOK || !xmlLiteralEntityValueReferencesValid(value[offset+1:quoteEnd-1]) {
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

func xmlLiteralParameterReference(value string, offset int) (string, int, bool) {
	if offset >= len(value) || value[offset] != '%' {
		return "", 0, false
	}
	start := offset + 1
	end := start
	for end < len(value) {
		r, size := utf8.DecodeRuneInString(value[end:])
		if !xmlLiteralNameChar(r) {
			break
		}
		end += size
	}
	name := value[start:end]
	if !xmlLiteralNameValid(name) || strings.ContainsRune(name, ':') || end >= len(value) || value[end] != ';' {
		return "", 0, false
	}
	return name, end + 1, true
}

func xmlLiteralEntityValueReferencesValid(value string) bool {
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
			_, end, ok := xmlLiteralParameterReference(value, offset)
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
		if !xmlCharacterReference(name) && (!xmlLiteralNameValid(name) || strings.ContainsRune(name, ':')) {
			return false
		}
		offset = end + 1
	}
	return true
}

func xmlLiteralEntityTail(value string, at int, parameter bool) (int, bool, bool, bool) {
	if at >= len(value) {
		return 0, false, false, false
	}
	if value[at] == '\'' || value[at] == '"' {
		end, ok := xmlLiteralEntityQuote(value, at)
		if !ok || xmlLiteralEntitySpace(value, end) >= len(value) || value[xmlLiteralEntitySpace(value, end)] != '>' {
			return 0, false, false, false
		}
		return xmlLiteralEntitySpace(value, end) + 1, false, false, true
	}
	word, next := xmlLiteralEntityWord(value, at)
	if word != "SYSTEM" && word != "PUBLIC" {
		return 0, false, false, false
	}
	space := xmlLiteralEntitySpace(value, next)
	if space == next {
		return 0, false, false, false
	}
	end, ok := xmlLiteralEntityQuote(value, space)
	if !ok {
		return 0, false, false, false
	}
	if word == "PUBLIC" {
		space = xmlLiteralEntitySpace(value, end)
		if space == end {
			return 0, false, false, false
		}
		end, ok = xmlLiteralEntityQuote(value, space)
		if !ok {
			return 0, false, false, false
		}
	}
	space = xmlLiteralEntitySpace(value, end)
	if space < len(value) && value[space] == '>' {
		return space + 1, false, true, true
	}
	if parameter {
		return 0, false, false, false
	}
	ndata, next := xmlLiteralEntityWord(value, space)
	if ndata != "NDATA" || next == space {
		return 0, false, false, false
	}
	nameStart := xmlLiteralEntitySpace(value, next)
	if nameStart == next {
		return 0, false, false, false
	}
	name, next := xmlLiteralEntityWord(value, nameStart)
	end = xmlLiteralEntitySpace(value, next)
	return end + 1, true, false, xmlLiteralNameValid(name) && !strings.ContainsRune(name, ':') && end < len(value) && value[end] == '>'
}

func xmlLiteralParameterEntityMayDeclare(value string, at int) bool {
	if at >= len(value) || value[at] != '\'' && value[at] != '"' {
		return true
	}
	end, ok := xmlLiteralEntityQuote(value, at)
	return !ok || strings.Contains(value[at+1:end-1], "<!ENTITY") || strings.ContainsRune(value[at+1:end-1], '%')
}

func xmlLiteralEntitySpace(value string, at int) int {
	for at < len(value) && strings.ContainsRune(" \t\r\n", rune(value[at])) {
		at++
	}
	return at
}

func xmlLiteralEntityQuote(value string, at int) (int, bool) {
	if at >= len(value) || value[at] != '\'' && value[at] != '"' {
		return 0, false
	}
	if end := strings.IndexByte(value[at+1:], value[at]); end >= 0 {
		return at + end + 2, true
	}
	return 0, false
}

func xmlLiteralEntityWord(value string, at int) (string, int) {
	start := at
	for at < len(value) {
		r, size := utf8.DecodeRuneInString(value[at:])
		if !xmlLiteralNameChar(r) {
			break
		}
		at += size
	}
	return value[start:at], at
}

func xmlDTDNamespaceUncertain(value string) bool {
	return strings.Contains(value, "<!ATTLIST") || strings.Contains(value, "%") || strings.Contains(value, "SYSTEM") || strings.Contains(value, "PUBLIC")
}

type xmlNameInterval struct {
	first, last rune
}

// These tables match XmlConvert.VerifyNCName on the runtime supported by the native engine.
var xmlNameStartRanges = [...]xmlNameInterval{
	{first: 0x41, last: 0x5A},
	{first: 0x5F, last: 0x5F},
	{first: 0x61, last: 0x7A},
	{first: 0xC0, last: 0xD6},
	{first: 0xD8, last: 0xF6},
	{first: 0xF8, last: 0x131},
	{first: 0x134, last: 0x13E},
	{first: 0x141, last: 0x148},
	{first: 0x14A, last: 0x17E},
	{first: 0x180, last: 0x1C3},
	{first: 0x1CD, last: 0x1F0},
	{first: 0x1F4, last: 0x1F5},
	{first: 0x1FA, last: 0x217},
	{first: 0x250, last: 0x2A8},
	{first: 0x2BB, last: 0x2C1},
	{first: 0x386, last: 0x386},
	{first: 0x388, last: 0x38A},
	{first: 0x38C, last: 0x38C},
	{first: 0x38E, last: 0x3A1},
	{first: 0x3A3, last: 0x3CE},
	{first: 0x3D0, last: 0x3D6},
	{first: 0x3DA, last: 0x3DA},
	{first: 0x3DC, last: 0x3DC},
	{first: 0x3DE, last: 0x3DE},
	{first: 0x3E0, last: 0x3E0},
	{first: 0x3E2, last: 0x3F3},
	{first: 0x401, last: 0x40C},
	{first: 0x40E, last: 0x44F},
	{first: 0x451, last: 0x45C},
	{first: 0x45E, last: 0x481},
	{first: 0x490, last: 0x4C4},
	{first: 0x4C7, last: 0x4C8},
	{first: 0x4CB, last: 0x4CC},
	{first: 0x4D0, last: 0x4EB},
	{first: 0x4EE, last: 0x4F5},
	{first: 0x4F8, last: 0x4F9},
	{first: 0x531, last: 0x556},
	{first: 0x559, last: 0x559},
	{first: 0x561, last: 0x586},
	{first: 0x5D0, last: 0x5EA},
	{first: 0x5F0, last: 0x5F2},
	{first: 0x621, last: 0x63A},
	{first: 0x641, last: 0x64A},
	{first: 0x671, last: 0x6B7},
	{first: 0x6BA, last: 0x6BE},
	{first: 0x6C0, last: 0x6CE},
	{first: 0x6D0, last: 0x6D3},
	{first: 0x6D5, last: 0x6D5},
	{first: 0x6E5, last: 0x6E6},
	{first: 0x905, last: 0x939},
	{first: 0x93D, last: 0x93D},
	{first: 0x958, last: 0x961},
	{first: 0x985, last: 0x98C},
	{first: 0x98F, last: 0x990},
	{first: 0x993, last: 0x9A8},
	{first: 0x9AA, last: 0x9B0},
	{first: 0x9B2, last: 0x9B2},
	{first: 0x9B6, last: 0x9B9},
	{first: 0x9DC, last: 0x9DD},
	{first: 0x9DF, last: 0x9E1},
	{first: 0x9F0, last: 0x9F1},
	{first: 0xA05, last: 0xA0A},
	{first: 0xA0F, last: 0xA10},
	{first: 0xA13, last: 0xA28},
	{first: 0xA2A, last: 0xA30},
	{first: 0xA32, last: 0xA33},
	{first: 0xA35, last: 0xA36},
	{first: 0xA38, last: 0xA39},
	{first: 0xA59, last: 0xA5C},
	{first: 0xA5E, last: 0xA5E},
	{first: 0xA72, last: 0xA74},
	{first: 0xA85, last: 0xA8B},
	{first: 0xA8D, last: 0xA8D},
	{first: 0xA8F, last: 0xA91},
	{first: 0xA93, last: 0xAA8},
	{first: 0xAAA, last: 0xAB0},
	{first: 0xAB2, last: 0xAB3},
	{first: 0xAB5, last: 0xAB9},
	{first: 0xABD, last: 0xABD},
	{first: 0xAE0, last: 0xAE0},
	{first: 0xB05, last: 0xB0C},
	{first: 0xB0F, last: 0xB10},
	{first: 0xB13, last: 0xB28},
	{first: 0xB2A, last: 0xB30},
	{first: 0xB32, last: 0xB33},
	{first: 0xB36, last: 0xB39},
	{first: 0xB3D, last: 0xB3D},
	{first: 0xB5C, last: 0xB5D},
	{first: 0xB5F, last: 0xB61},
	{first: 0xB85, last: 0xB8A},
	{first: 0xB8E, last: 0xB90},
	{first: 0xB92, last: 0xB95},
	{first: 0xB99, last: 0xB9A},
	{first: 0xB9C, last: 0xB9C},
	{first: 0xB9E, last: 0xB9F},
	{first: 0xBA3, last: 0xBA4},
	{first: 0xBA8, last: 0xBAA},
	{first: 0xBAE, last: 0xBB5},
	{first: 0xBB7, last: 0xBB9},
	{first: 0xC05, last: 0xC0C},
	{first: 0xC0E, last: 0xC10},
	{first: 0xC12, last: 0xC28},
	{first: 0xC2A, last: 0xC33},
	{first: 0xC35, last: 0xC39},
	{first: 0xC60, last: 0xC61},
	{first: 0xC85, last: 0xC8C},
	{first: 0xC8E, last: 0xC90},
	{first: 0xC92, last: 0xCA8},
	{first: 0xCAA, last: 0xCB3},
	{first: 0xCB5, last: 0xCB9},
	{first: 0xCDE, last: 0xCDE},
	{first: 0xCE0, last: 0xCE1},
	{first: 0xD05, last: 0xD0C},
	{first: 0xD0E, last: 0xD10},
	{first: 0xD12, last: 0xD28},
	{first: 0xD2A, last: 0xD39},
	{first: 0xD60, last: 0xD61},
	{first: 0xE01, last: 0xE2E},
	{first: 0xE30, last: 0xE30},
	{first: 0xE32, last: 0xE33},
	{first: 0xE40, last: 0xE45},
	{first: 0xE81, last: 0xE82},
	{first: 0xE84, last: 0xE84},
	{first: 0xE87, last: 0xE88},
	{first: 0xE8A, last: 0xE8A},
	{first: 0xE8D, last: 0xE8D},
	{first: 0xE94, last: 0xE97},
	{first: 0xE99, last: 0xE9F},
	{first: 0xEA1, last: 0xEA3},
	{first: 0xEA5, last: 0xEA5},
	{first: 0xEA7, last: 0xEA7},
	{first: 0xEAA, last: 0xEAB},
	{first: 0xEAD, last: 0xEAE},
	{first: 0xEB0, last: 0xEB0},
	{first: 0xEB2, last: 0xEB3},
	{first: 0xEBD, last: 0xEBD},
	{first: 0xEC0, last: 0xEC4},
	{first: 0xF40, last: 0xF47},
	{first: 0xF49, last: 0xF69},
	{first: 0x10A0, last: 0x10C5},
	{first: 0x10D0, last: 0x10F6},
	{first: 0x1100, last: 0x1100},
	{first: 0x1102, last: 0x1103},
	{first: 0x1105, last: 0x1107},
	{first: 0x1109, last: 0x1109},
	{first: 0x110B, last: 0x110C},
	{first: 0x110E, last: 0x1112},
	{first: 0x113C, last: 0x113C},
	{first: 0x113E, last: 0x113E},
	{first: 0x1140, last: 0x1140},
	{first: 0x114C, last: 0x114C},
	{first: 0x114E, last: 0x114E},
	{first: 0x1150, last: 0x1150},
	{first: 0x1154, last: 0x1155},
	{first: 0x1159, last: 0x1159},
	{first: 0x115F, last: 0x1161},
	{first: 0x1163, last: 0x1163},
	{first: 0x1165, last: 0x1165},
	{first: 0x1167, last: 0x1167},
	{first: 0x1169, last: 0x1169},
	{first: 0x116D, last: 0x116E},
	{first: 0x1172, last: 0x1173},
	{first: 0x1175, last: 0x1175},
	{first: 0x119E, last: 0x119E},
	{first: 0x11A8, last: 0x11A8},
	{first: 0x11AB, last: 0x11AB},
	{first: 0x11AE, last: 0x11AF},
	{first: 0x11B7, last: 0x11B8},
	{first: 0x11BA, last: 0x11BA},
	{first: 0x11BC, last: 0x11C2},
	{first: 0x11EB, last: 0x11EB},
	{first: 0x11F0, last: 0x11F0},
	{first: 0x11F9, last: 0x11F9},
	{first: 0x1E00, last: 0x1E9B},
	{first: 0x1EA0, last: 0x1EF9},
	{first: 0x1F00, last: 0x1F15},
	{first: 0x1F18, last: 0x1F1D},
	{first: 0x1F20, last: 0x1F45},
	{first: 0x1F48, last: 0x1F4D},
	{first: 0x1F50, last: 0x1F57},
	{first: 0x1F59, last: 0x1F59},
	{first: 0x1F5B, last: 0x1F5B},
	{first: 0x1F5D, last: 0x1F5D},
	{first: 0x1F5F, last: 0x1F7D},
	{first: 0x1F80, last: 0x1FB4},
	{first: 0x1FB6, last: 0x1FBC},
	{first: 0x1FBE, last: 0x1FBE},
	{first: 0x1FC2, last: 0x1FC4},
	{first: 0x1FC6, last: 0x1FCC},
	{first: 0x1FD0, last: 0x1FD3},
	{first: 0x1FD6, last: 0x1FDB},
	{first: 0x1FE0, last: 0x1FEC},
	{first: 0x1FF2, last: 0x1FF4},
	{first: 0x1FF6, last: 0x1FFC},
	{first: 0x2126, last: 0x2126},
	{first: 0x212A, last: 0x212B},
	{first: 0x212E, last: 0x212E},
	{first: 0x2180, last: 0x2182},
	{first: 0x3007, last: 0x3007},
	{first: 0x3021, last: 0x3029},
	{first: 0x3041, last: 0x3094},
	{first: 0x30A1, last: 0x30FA},
	{first: 0x3105, last: 0x312C},
	{first: 0x4E00, last: 0x9FA5},
	{first: 0xAC00, last: 0xD7A3},
}

var xmlNameCharRanges = [...]xmlNameInterval{
	{first: 0x2D, last: 0x2E},
	{first: 0x30, last: 0x39},
	{first: 0x41, last: 0x5A},
	{first: 0x5F, last: 0x5F},
	{first: 0x61, last: 0x7A},
	{first: 0xB7, last: 0xB7},
	{first: 0xC0, last: 0xD6},
	{first: 0xD8, last: 0xF6},
	{first: 0xF8, last: 0x131},
	{first: 0x134, last: 0x13E},
	{first: 0x141, last: 0x148},
	{first: 0x14A, last: 0x17E},
	{first: 0x180, last: 0x1C3},
	{first: 0x1CD, last: 0x1F0},
	{first: 0x1F4, last: 0x1F5},
	{first: 0x1FA, last: 0x217},
	{first: 0x250, last: 0x2A8},
	{first: 0x2BB, last: 0x2C1},
	{first: 0x2D0, last: 0x2D1},
	{first: 0x300, last: 0x345},
	{first: 0x360, last: 0x361},
	{first: 0x386, last: 0x38A},
	{first: 0x38C, last: 0x38C},
	{first: 0x38E, last: 0x3A1},
	{first: 0x3A3, last: 0x3CE},
	{first: 0x3D0, last: 0x3D6},
	{first: 0x3DA, last: 0x3DA},
	{first: 0x3DC, last: 0x3DC},
	{first: 0x3DE, last: 0x3DE},
	{first: 0x3E0, last: 0x3E0},
	{first: 0x3E2, last: 0x3F3},
	{first: 0x401, last: 0x40C},
	{first: 0x40E, last: 0x44F},
	{first: 0x451, last: 0x45C},
	{first: 0x45E, last: 0x481},
	{first: 0x483, last: 0x486},
	{first: 0x490, last: 0x4C4},
	{first: 0x4C7, last: 0x4C8},
	{first: 0x4CB, last: 0x4CC},
	{first: 0x4D0, last: 0x4EB},
	{first: 0x4EE, last: 0x4F5},
	{first: 0x4F8, last: 0x4F9},
	{first: 0x531, last: 0x556},
	{first: 0x559, last: 0x559},
	{first: 0x561, last: 0x586},
	{first: 0x591, last: 0x5A1},
	{first: 0x5A3, last: 0x5B9},
	{first: 0x5BB, last: 0x5BD},
	{first: 0x5BF, last: 0x5BF},
	{first: 0x5C1, last: 0x5C2},
	{first: 0x5C4, last: 0x5C4},
	{first: 0x5D0, last: 0x5EA},
	{first: 0x5F0, last: 0x5F2},
	{first: 0x621, last: 0x63A},
	{first: 0x640, last: 0x652},
	{first: 0x660, last: 0x669},
	{first: 0x670, last: 0x6B7},
	{first: 0x6BA, last: 0x6BE},
	{first: 0x6C0, last: 0x6CE},
	{first: 0x6D0, last: 0x6D3},
	{first: 0x6D5, last: 0x6E8},
	{first: 0x6EA, last: 0x6ED},
	{first: 0x6F0, last: 0x6F9},
	{first: 0x901, last: 0x903},
	{first: 0x905, last: 0x939},
	{first: 0x93C, last: 0x94D},
	{first: 0x951, last: 0x954},
	{first: 0x958, last: 0x963},
	{first: 0x966, last: 0x96F},
	{first: 0x981, last: 0x983},
	{first: 0x985, last: 0x98C},
	{first: 0x98F, last: 0x990},
	{first: 0x993, last: 0x9A8},
	{first: 0x9AA, last: 0x9B0},
	{first: 0x9B2, last: 0x9B2},
	{first: 0x9B6, last: 0x9B9},
	{first: 0x9BC, last: 0x9BC},
	{first: 0x9BE, last: 0x9C4},
	{first: 0x9C7, last: 0x9C8},
	{first: 0x9CB, last: 0x9CD},
	{first: 0x9D7, last: 0x9D7},
	{first: 0x9DC, last: 0x9DD},
	{first: 0x9DF, last: 0x9E3},
	{first: 0x9E6, last: 0x9F1},
	{first: 0xA02, last: 0xA02},
	{first: 0xA05, last: 0xA0A},
	{first: 0xA0F, last: 0xA10},
	{first: 0xA13, last: 0xA28},
	{first: 0xA2A, last: 0xA30},
	{first: 0xA32, last: 0xA33},
	{first: 0xA35, last: 0xA36},
	{first: 0xA38, last: 0xA39},
	{first: 0xA3C, last: 0xA3C},
	{first: 0xA3E, last: 0xA42},
	{first: 0xA47, last: 0xA48},
	{first: 0xA4B, last: 0xA4D},
	{first: 0xA59, last: 0xA5C},
	{first: 0xA5E, last: 0xA5E},
	{first: 0xA66, last: 0xA74},
	{first: 0xA81, last: 0xA83},
	{first: 0xA85, last: 0xA8B},
	{first: 0xA8D, last: 0xA8D},
	{first: 0xA8F, last: 0xA91},
	{first: 0xA93, last: 0xAA8},
	{first: 0xAAA, last: 0xAB0},
	{first: 0xAB2, last: 0xAB3},
	{first: 0xAB5, last: 0xAB9},
	{first: 0xABC, last: 0xAC5},
	{first: 0xAC7, last: 0xAC9},
	{first: 0xACB, last: 0xACD},
	{first: 0xAE0, last: 0xAE0},
	{first: 0xAE6, last: 0xAEF},
	{first: 0xB01, last: 0xB03},
	{first: 0xB05, last: 0xB0C},
	{first: 0xB0F, last: 0xB10},
	{first: 0xB13, last: 0xB28},
	{first: 0xB2A, last: 0xB30},
	{first: 0xB32, last: 0xB33},
	{first: 0xB36, last: 0xB39},
	{first: 0xB3C, last: 0xB43},
	{first: 0xB47, last: 0xB48},
	{first: 0xB4B, last: 0xB4D},
	{first: 0xB56, last: 0xB57},
	{first: 0xB5C, last: 0xB5D},
	{first: 0xB5F, last: 0xB61},
	{first: 0xB66, last: 0xB6F},
	{first: 0xB82, last: 0xB83},
	{first: 0xB85, last: 0xB8A},
	{first: 0xB8E, last: 0xB90},
	{first: 0xB92, last: 0xB95},
	{first: 0xB99, last: 0xB9A},
	{first: 0xB9C, last: 0xB9C},
	{first: 0xB9E, last: 0xB9F},
	{first: 0xBA3, last: 0xBA4},
	{first: 0xBA8, last: 0xBAA},
	{first: 0xBAE, last: 0xBB5},
	{first: 0xBB7, last: 0xBB9},
	{first: 0xBBE, last: 0xBC2},
	{first: 0xBC6, last: 0xBC8},
	{first: 0xBCA, last: 0xBCD},
	{first: 0xBD7, last: 0xBD7},
	{first: 0xBE7, last: 0xBEF},
	{first: 0xC01, last: 0xC03},
	{first: 0xC05, last: 0xC0C},
	{first: 0xC0E, last: 0xC10},
	{first: 0xC12, last: 0xC28},
	{first: 0xC2A, last: 0xC33},
	{first: 0xC35, last: 0xC39},
	{first: 0xC3E, last: 0xC44},
	{first: 0xC46, last: 0xC48},
	{first: 0xC4A, last: 0xC4D},
	{first: 0xC55, last: 0xC56},
	{first: 0xC60, last: 0xC61},
	{first: 0xC66, last: 0xC6F},
	{first: 0xC82, last: 0xC83},
	{first: 0xC85, last: 0xC8C},
	{first: 0xC8E, last: 0xC90},
	{first: 0xC92, last: 0xCA8},
	{first: 0xCAA, last: 0xCB3},
	{first: 0xCB5, last: 0xCB9},
	{first: 0xCBE, last: 0xCC4},
	{first: 0xCC6, last: 0xCC8},
	{first: 0xCCA, last: 0xCCD},
	{first: 0xCD5, last: 0xCD6},
	{first: 0xCDE, last: 0xCDE},
	{first: 0xCE0, last: 0xCE1},
	{first: 0xCE6, last: 0xCEF},
	{first: 0xD02, last: 0xD03},
	{first: 0xD05, last: 0xD0C},
	{first: 0xD0E, last: 0xD10},
	{first: 0xD12, last: 0xD28},
	{first: 0xD2A, last: 0xD39},
	{first: 0xD3E, last: 0xD43},
	{first: 0xD46, last: 0xD48},
	{first: 0xD4A, last: 0xD4D},
	{first: 0xD57, last: 0xD57},
	{first: 0xD60, last: 0xD61},
	{first: 0xD66, last: 0xD6F},
	{first: 0xE01, last: 0xE2E},
	{first: 0xE30, last: 0xE3A},
	{first: 0xE40, last: 0xE4E},
	{first: 0xE50, last: 0xE59},
	{first: 0xE81, last: 0xE82},
	{first: 0xE84, last: 0xE84},
	{first: 0xE87, last: 0xE88},
	{first: 0xE8A, last: 0xE8A},
	{first: 0xE8D, last: 0xE8D},
	{first: 0xE94, last: 0xE97},
	{first: 0xE99, last: 0xE9F},
	{first: 0xEA1, last: 0xEA3},
	{first: 0xEA5, last: 0xEA5},
	{first: 0xEA7, last: 0xEA7},
	{first: 0xEAA, last: 0xEAB},
	{first: 0xEAD, last: 0xEAE},
	{first: 0xEB0, last: 0xEB9},
	{first: 0xEBB, last: 0xEBD},
	{first: 0xEC0, last: 0xEC4},
	{first: 0xEC6, last: 0xEC6},
	{first: 0xEC8, last: 0xECD},
	{first: 0xED0, last: 0xED9},
	{first: 0xF18, last: 0xF19},
	{first: 0xF20, last: 0xF29},
	{first: 0xF35, last: 0xF35},
	{first: 0xF37, last: 0xF37},
	{first: 0xF39, last: 0xF39},
	{first: 0xF3E, last: 0xF47},
	{first: 0xF49, last: 0xF69},
	{first: 0xF71, last: 0xF84},
	{first: 0xF86, last: 0xF8B},
	{first: 0xF90, last: 0xF95},
	{first: 0xF97, last: 0xF97},
	{first: 0xF99, last: 0xFAD},
	{first: 0xFB1, last: 0xFB7},
	{first: 0xFB9, last: 0xFB9},
	{first: 0x10A0, last: 0x10C5},
	{first: 0x10D0, last: 0x10F6},
	{first: 0x1100, last: 0x1100},
	{first: 0x1102, last: 0x1103},
	{first: 0x1105, last: 0x1107},
	{first: 0x1109, last: 0x1109},
	{first: 0x110B, last: 0x110C},
	{first: 0x110E, last: 0x1112},
	{first: 0x113C, last: 0x113C},
	{first: 0x113E, last: 0x113E},
	{first: 0x1140, last: 0x1140},
	{first: 0x114C, last: 0x114C},
	{first: 0x114E, last: 0x114E},
	{first: 0x1150, last: 0x1150},
	{first: 0x1154, last: 0x1155},
	{first: 0x1159, last: 0x1159},
	{first: 0x115F, last: 0x1161},
	{first: 0x1163, last: 0x1163},
	{first: 0x1165, last: 0x1165},
	{first: 0x1167, last: 0x1167},
	{first: 0x1169, last: 0x1169},
	{first: 0x116D, last: 0x116E},
	{first: 0x1172, last: 0x1173},
	{first: 0x1175, last: 0x1175},
	{first: 0x119E, last: 0x119E},
	{first: 0x11A8, last: 0x11A8},
	{first: 0x11AB, last: 0x11AB},
	{first: 0x11AE, last: 0x11AF},
	{first: 0x11B7, last: 0x11B8},
	{first: 0x11BA, last: 0x11BA},
	{first: 0x11BC, last: 0x11C2},
	{first: 0x11EB, last: 0x11EB},
	{first: 0x11F0, last: 0x11F0},
	{first: 0x11F9, last: 0x11F9},
	{first: 0x1E00, last: 0x1E9B},
	{first: 0x1EA0, last: 0x1EF9},
	{first: 0x1F00, last: 0x1F15},
	{first: 0x1F18, last: 0x1F1D},
	{first: 0x1F20, last: 0x1F45},
	{first: 0x1F48, last: 0x1F4D},
	{first: 0x1F50, last: 0x1F57},
	{first: 0x1F59, last: 0x1F59},
	{first: 0x1F5B, last: 0x1F5B},
	{first: 0x1F5D, last: 0x1F5D},
	{first: 0x1F5F, last: 0x1F7D},
	{first: 0x1F80, last: 0x1FB4},
	{first: 0x1FB6, last: 0x1FBC},
	{first: 0x1FBE, last: 0x1FBE},
	{first: 0x1FC2, last: 0x1FC4},
	{first: 0x1FC6, last: 0x1FCC},
	{first: 0x1FD0, last: 0x1FD3},
	{first: 0x1FD6, last: 0x1FDB},
	{first: 0x1FE0, last: 0x1FEC},
	{first: 0x1FF2, last: 0x1FF4},
	{first: 0x1FF6, last: 0x1FFC},
	{first: 0x20D0, last: 0x20DC},
	{first: 0x20E1, last: 0x20E1},
	{first: 0x2126, last: 0x2126},
	{first: 0x212A, last: 0x212B},
	{first: 0x212E, last: 0x212E},
	{first: 0x2180, last: 0x2182},
	{first: 0x3005, last: 0x3005},
	{first: 0x3007, last: 0x3007},
	{first: 0x3021, last: 0x302F},
	{first: 0x3031, last: 0x3035},
	{first: 0x3041, last: 0x3094},
	{first: 0x3099, last: 0x309A},
	{first: 0x309D, last: 0x309E},
	{first: 0x30A1, last: 0x30FA},
	{first: 0x30FC, last: 0x30FE},
	{first: 0x3105, last: 0x312C},
	{first: 0x4E00, last: 0x9FA5},
	{first: 0xAC00, last: 0xD7A3},
}

func xmlNameIn(table []xmlNameInterval, value rune) bool {
	for _, current := range table {
		if value < current.first {
			return false
		}
		if value <= current.last {
			return true
		}
	}
	return false
}

func xmlNameStartRune(value rune) bool {
	return value == ':' || xmlNameIn(xmlNameStartRanges[:], value)
}

func xmlNameChar(value rune) bool {
	return value == ':' || xmlNameIn(xmlNameCharRanges[:], value)
}

func xmlLiteralNameChar(value rune) bool {
	return xmlNameChar(value)
}

func xmlLiteralTagEnd(value string, start int) (int, bool) {
	quote, brackets := byte(0), 0
	for i := start; i < len(value); i++ {
		c := value[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '[':
			brackets++
		case ']':
			if brackets > 0 {
				brackets--
			}
		case '>':
			if brackets == 0 {
				return i, true
			}
		}
	}
	return 0, false
}

func xmlLiteralDoctypeEnd(value string, start int) (int, bool) {
	quote, brackets := byte(0), 0
	for i := start; i < len(value); i++ {
		if quote != 0 {
			if value[i] == quote {
				quote = 0
			}
			continue
		}
		if value[i] == '\'' || value[i] == '"' {
			quote = value[i]
			continue
		}
		if strings.HasPrefix(value[i:], "<!--") {
			end := strings.Index(value[i+4:], "-->")
			if end < 0 {
				return 0, false
			}
			i += end + 6
			continue
		}
		if brackets > 0 && strings.HasPrefix(value[i:], "<?") {
			end := strings.Index(value[i+2:], "?>")
			if end < 0 {
				return 0, false
			}
			i += end + 3
			continue
		}
		switch value[i] {
		case '[':
			brackets++
		case ']':
			if brackets > 0 {
				brackets--
			}
		case '>':
			if brackets == 0 {
				return i, true
			}
		}
	}
	return 0, false
}

func xmlLiteralDoctypeName(value string) (string, bool) {
	const prefix = "<!DOCTYPE"
	if !strings.HasPrefix(value, prefix) {
		return "", false
	}
	at := len(prefix)
	if at >= len(value) || !strings.ContainsRune(" \t\r\n", rune(value[at])) {
		return "", false
	}
	at = xmlLiteralEntitySpace(value, at)
	start := at
	for at < len(value) {
		r, size := utf8.DecodeRuneInString(value[at:])
		if !xmlLiteralNameChar(r) {
			break
		}
		at += size
	}
	name := value[start:at]
	if !xmlLiteralNameValid(name) || at == start {
		return "", false
	}
	if at >= len(value) || !strings.ContainsRune(" \t\r\n[>", rune(value[at])) {
		return "", false
	}
	return name, true
}

// InvalidXMLXPath reports only definite delimiter failures. XPath semantics
// and namespace resolution remain runtime responsibilities.
func InvalidXMLXPath(xpath string) bool {
	if strings.TrimSpace(xpath) == "" {
		return true
	}
	quote, brackets, parentheses := byte(0), 0, 0
	for i := 0; i < len(xpath); i++ {
		c := xpath[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '[':
			brackets++
		case ']':
			if brackets == 0 {
				return true
			}
			brackets--
		case '(':
			parentheses++
		case ')':
			if parentheses == 0 {
				return true
			}
			parentheses--
		}
	}
	if quote != 0 || brackets != 0 || parentheses != 0 {
		return true
	}
	trimmed := strings.TrimSpace(xpath)
	if trimmed == "//" {
		return true
	}
	if xpathInvalidAxis(trimmed) || xpathInvalidPredicate(trimmed) || xpathInvalidFunctions(trimmed) {
		return true
	}
	return false
}

// XMLXPathCanSelectNodes proves a plain location path is a supported node-set XPath.
// Unsupported predicates, functions, unions, and namespace prefixes remain unknown.
func XMLXPathCanSelectNodes(xpath string) bool {
	xpath = trimXPathSpace(xpath)
	if xpath == "" || !utf8.ValidString(xpath) || InvalidXMLXPath(xpath) || xpathHasUnboundPrefix(xpath) {
		return false
	}
	return xpathNodeSetPath(xpath)
}

func trimXPathSpace(value string) string {
	return strings.Trim(value, " \t\r\n")
}

func xpathHasUnboundPrefix(value string) bool {
	var quote byte
	for index := 0; index < len(value); index++ {
		if quote != 0 {
			if value[index] == quote {
				quote = 0
			}
			continue
		}
		switch value[index] {
		case '\'', '"':
			quote = value[index]
		case ':':
			if index+1 >= len(value) || value[index+1] != ':' {
				return true
			}
			index++
		}
	}
	return false
}

type xpathNodeSetParser struct {
	value string
	at    int
}

func xpathNodeSetPath(value string) bool {
	value = trimXPathSpace(value)
	if value == "" || strings.Contains(value, "|") {
		return false
	}
	parser := xpathNodeSetParser{value: value}
	parser.skip()
	if value == "/" {
		return true
	}
	if parser.at < len(value) && value[parser.at] == '/' {
		parser.at++
		if parser.at < len(value) && value[parser.at] == '/' {
			parser.at++
		}
	}
	if !parser.step() {
		return false
	}
	for {
		parser.skip()
		if parser.at == len(value) {
			return true
		}
		if value[parser.at] != '/' {
			return false
		}
		parser.at++
		if parser.at < len(value) && value[parser.at] == '/' {
			parser.at++
		}
		if parser.at == len(value) || !parser.step() {
			return false
		}
	}
}

func (parser *xpathNodeSetParser) step() bool {
	parser.skip()
	if parser.at >= len(parser.value) {
		return false
	}
	switch parser.value[parser.at] {
	case '.':
		parser.at++
		if parser.at < len(parser.value) && parser.value[parser.at] == '.' {
			parser.at++
		}
		return true
	case '@':
		parser.at++
		return parser.nameOrWildcard()
	case '*':
		parser.at++
		return true
	}
	name, ok := parser.name()
	if !ok {
		return false
	}
	parser.skip()
	if parser.at+1 < len(parser.value) && parser.value[parser.at:parser.at+2] == "::" {
		if !xpathAxisName(name) {
			return false
		}
		parser.at += 2
		parser.skip()
		return parser.nameOrWildcard()
	}
	return true
}

func (parser *xpathNodeSetParser) nameOrWildcard() bool {
	if parser.at < len(parser.value) && parser.value[parser.at] == '*' {
		parser.at++
		return true
	}
	_, ok := parser.name()
	return ok
}

func (parser *xpathNodeSetParser) name() (string, bool) {
	start := parser.at
	for parser.at < len(parser.value) {
		r, size := utf8.DecodeRuneInString(parser.value[parser.at:])
		if parser.at == start {
			if !xmlNameStartRune(r) || r == ':' {
				return "", false
			}
		} else if !xmlNameChar(r) || r == ':' {
			break
		}
		parser.at += size
	}
	return parser.value[start:parser.at], parser.at > start
}

func (parser *xpathNodeSetParser) skip() {
	for parser.at < len(parser.value) && strings.ContainsRune(" \t\r\n", rune(parser.value[parser.at])) {
		parser.at++
	}
}

func xpathAxisName(name string) bool {
	switch name {
	case "ancestor", "ancestor-or-self", "attribute", "child", "descendant", "descendant-or-self", "following", "following-sibling", "parent", "preceding", "preceding-sibling", "self", "namespace":
		return true
	default:
		return false
	}
}

func xpathInvalidAxis(xpath string) bool {
	axes := map[string]bool{
		"ancestor": true, "ancestor-or-self": true, "attribute": true, "child": true, "descendant": true,
		"descendant-or-self": true, "following": true, "following-sibling": true, "parent": true,
		"preceding": true, "preceding-sibling": true, "self": true, "namespace": true,
	}
	for offset := 0; ; {
		index := xpathAxisDelimiter(xpath, offset)
		if index < 0 {
			return false
		}
		end := index - 1
		for end >= 0 && strings.ContainsRune(" \t\r\n", rune(xpath[end])) {
			end--
		}
		start := end
		for start >= 0 && (xpath[start] >= 'A' && xpath[start] <= 'Z' || xpath[start] >= 'a' && xpath[start] <= 'z' || xpath[start] == '-') {
			start--
		}
		if end < start+1 || !axes[xpath[start+1:end+1]] {
			return true
		}
		offset = index + 2
	}
}

func xpathAxisDelimiter(xpath string, start int) int {
	quote := byte(0)
	for index := start; index+1 < len(xpath); index++ {
		if quote != 0 {
			if xpath[index] == quote {
				quote = 0
			}
			continue
		}
		if xpath[index] == '\'' || xpath[index] == '"' {
			quote = xpath[index]
			continue
		}
		if xpath[index] == ':' && xpath[index+1] == ':' {
			return index
		}
	}
	return -1
}

func xpathInvalidPredicate(xpath string) bool {
	for offset := 0; offset < len(xpath); {
		start := xpathNextPredicateStart(xpath, offset)
		if start < 0 {
			return false
		}
		depth, quote := 1, byte(0)
		end := start + 1
		for end < len(xpath) && depth > 0 {
			if quote != 0 {
				if xpath[end] == quote {
					quote = 0
				}
				end++
				continue
			}
			switch xpath[end] {
			case '\'', '"':
				quote = xpath[end]
			case '[':
				depth++
			case ']':
				depth--
			}
			end++
		}
		if depth != 0 {
			return true
		}
		body := strings.TrimSpace(xpath[start+1 : end-1])
		if end < len(xpath) && (xpath[end] >= '0' && xpath[end] <= '9' || xpath[end] >= 'A' && xpath[end] <= 'Z' || xpath[end] >= 'a' && xpath[end] <= 'z' || xpath[end] == '_') {
			return true
		}
		if body == "" || xpathPredicateEndsWithOperator(body) || xpathPredicateInvalidArguments(body) {
			return true
		}
		offset = end
	}
	return false
}

func xpathPredicateInvalidArguments(value string) bool {
	depth := 0
	quote := byte(0)
	previous := byte(0)
	for at := 0; at < len(value); at++ {
		c := value[at]
		if quote != 0 {
			if c == quote {
				quote = 0
				previous = c
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case ' ', '\t', '\r', '\n':
			continue
		case '(':
			start := at
			for start > 0 && xpathNameRune(rune(value[start-1])) {
				start--
			}
			name := value[start:at]
			if name == "not" || name == "count" {
				end := at + 1
				for end < len(value) && strings.ContainsRune(" \t\r\n", rune(value[end])) {
					end++
				}
				if end < len(value) && value[end] == ')' {
					return true
				}
			}
			depth++
		case ')':
			if previous == ',' {
				return true
			}
			depth--
		case ',':
			if depth == 0 || previous == '(' || previous == ',' {
				return true
			}
		default:
			if c >= '0' && c <= '9' && previous >= '0' && previous <= '9' && at > 0 && strings.ContainsRune(" \t\r\n", rune(value[at-1])) {
				return true
			}
		}
		previous = c
	}
	return false
}

func xpathNextPredicateStart(xpath string, offset int) int {
	quote := byte(0)
	for index := offset; index < len(xpath); index++ {
		if quote != 0 {
			if xpath[index] == quote {
				quote = 0
			}
			continue
		}
		switch xpath[index] {
		case '\'', '"':
			quote = xpath[index]
		case '[':
			return index
		}
	}
	return -1
}

func xpathPredicateEndsWithOperator(value string) bool {
	needOperand, afterSlash := true, false
	for at := 0; at < len(value); {
		switch value[at] {
		case ' ', '\t', '\r', '\n':
			at++
			continue
		case '\'', '"':
			end := strings.IndexByte(value[at+1:], value[at])
			if end < 0 {
				return false
			}
			at += end + 2
			needOperand = false
		case '*':
			needOperand = !needOperand && !afterSlash
			at++
		case '/':
			if afterSlash {
				return true
			}
			needOperand = !needOperand
			at++
			if at < len(value) && value[at] == '/' {
				needOperand = true
				at++
			}
			afterSlash = true
			continue
		case '+', '-', '=', '!', '<', '>', '|', ',', '(', '[', '@', '$':
			needOperand = true
			at++
		case ')', ']':
			needOperand = false
			at++
		default:
			start := at
			if value[at] >= '0' && value[at] <= '9' {
				for at < len(value) && (value[at] >= '0' && value[at] <= '9' || value[at] == '.') {
					at++
				}
			} else {
				for at < len(value) {
					r, size := utf8.DecodeRuneInString(value[at:])
					if !xpathNameRune(r) {
						break
					}
					at += size
				}
			}
			if at == start {
				return false
			}
			token := value[start:at]
			switch token {
			case "and", "or", "mod", "div":
				needOperand = !needOperand && !afterSlash
			default:
				needOperand = strings.HasSuffix(token, ":")
			}
		}
		afterSlash = false
	}
	return needOperand
}

func xpathNameRune(value rune) bool {
	return unicode.IsLetter(value) || unicode.IsDigit(value) || unicode.Is(unicode.Mn, value) || unicode.Is(unicode.Mc, value) || strings.ContainsRune("._:-\u00b7\u0387", value)
}
