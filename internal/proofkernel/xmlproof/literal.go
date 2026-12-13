package xmlproof

import (
	"encoding/xml"
	"io"
	"strconv"
	"strings"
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
