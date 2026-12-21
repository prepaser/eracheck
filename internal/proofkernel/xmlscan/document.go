// Package xmlscan reads XML structure without deciding which DTDs a caller can accept.
package xmlscan

import (
	"maps"
	"strconv"
	"strings"
)

type Document struct {
	Root, RootAttributes               string
	Doctype, DoctypeName, AfterDoctype string
	Uncertain                          bool
}

// Scan returns false for definite structural errors. A successful scan can still require runtime interpretation.
func Scan(value string) (Document, bool) {
	var doc Document
	if !doc.scan(value) {
		return Document{}, false
	}
	doc.Uncertain = doc.Uncertain || runtimeSpecificCharacterReference(value)
	return doc, true
}

func Invalid(value string) bool {
	var doc Document
	return !doc.scan(value)
}

func (doc *Document) scan(value string) bool {
	if trimSpace(value) == "" {
		return false
	}
	stack := make([]elementFrame, 0, 4)
	entities := map[string]bool{"amp": true, "apos": true, "gt": true, "lt": true, "quot": true}
	namespaceDefaults := namespaceScope{"xml": true, "xmlns": true}
	namespaceURIDefaults := namespaceURIScope{"xml": namespaceURI, "xmlns": namespaceDeclarationsURI}
	for i := 0; i < len(value); i++ {
		if value[i] != '<' {
			end := strings.IndexByte(value[i:], '<')
			if end < 0 {
				end = len(value) - i
			}
			text := value[i : i+end]
			if !textValid(text, entities) || strings.Contains(text, "]]>") {
				return false
			}
			if len(stack) == 0 && trimSpace(text) != "" {
				return false
			}
			i += end - 1
			continue
		}
		if i+1 == len(value) {
			return false
		}
		switch {
		case strings.HasPrefix(value[i:], "<!--"):
			end := strings.Index(value[i+4:], "-->")
			if end < 0 {
				return false
			}
			comment := value[i+4 : i+4+end]
			if !ValidCDATA(comment) || strings.Contains(comment, "--") || strings.HasSuffix(comment, "-") {
				return false
			}
			i += 4 + end + 2
		case strings.HasPrefix(value[i:], "<![CDATA["):
			end := strings.Index(value[i+9:], "]]>")
			if end < 0 || len(stack) == 0 {
				return false
			}
			if !ValidCDATA(value[i+9 : i+9+end]) {
				return false
			}
			i += 9 + end + 2
		case strings.HasPrefix(value[i:], "<!DOCTYPE"):
			if doc.Root != "" || doc.Doctype != "" {
				return false
			}
			end, ok := doctypeEnd(value, i+2)
			if !ok {
				return false
			}
			dtd := value[i : end+1]
			name, nameOK := doctypeName(dtd)
			if !nameOK {
				return false
			}
			if !collectEntityDeclarations(entities, dtd) {
				return false
			}
			if dtdNamespaceUncertain(dtd) {
				namespaceDefaults["*"] = true
			}
			doc.Doctype, doc.DoctypeName, doc.AfterDoctype = dtd, name, value[end+1:]
			i = end
		case strings.HasPrefix(value[i:], "<?"):
			end := strings.Index(value[i+2:], "?>")
			if end < 1 {
				return false
			}
			instruction := value[i+2 : i+2+end]
			targetEnd := 0
			for targetEnd < len(instruction) && !strings.ContainsRune(" \t\r\n", rune(instruction[targetEnd])) {
				targetEnd++
			}
			if targetEnd == 0 || strings.ContainsRune(instruction[:targetEnd], ':') || !ValidName(instruction[:targetEnd]) {
				return false
			}
			if strings.EqualFold(instruction[:targetEnd], "xml") {
				if instruction[:targetEnd] != "xml" || i != 0 || targetEnd == len(instruction) || !doc.declarationValid(instruction[targetEnd:]) {
					return false
				}
			} else if !ValidCDATA(instruction) {
				return false
			}
			i += 2 + end + 1
		default:
			end, ok := tagEnd(value, i+1)
			if !ok {
				return false
			}
			closing := value[i+1] == '/'
			name, nameEnd, ok := elementName(value, i+1, end, closing)
			if !ok {
				return false
			}
			if closing {
				if trimSpace(value[nameEnd:end]) != "" || len(stack) == 0 || stack[len(stack)-1].name != name || !qualifiedNameValid(name, stack[len(stack)-1].namespaces) {
					return false
				}
				stack = stack[:len(stack)-1]
			} else {
				if len(stack) == 0 && doc.Root != "" {
					return false
				}
				namespaces, namespaceURIs := namespaceDefaults, namespaceURIDefaults
				if len(stack) > 0 {
					parent := stack[len(stack)-1]
					namespaces, namespaceURIs = parent.namespaces, parent.namespaceURIs
				}
				namespaces, namespaceURIs = maps.Clone(namespaces), maps.Clone(namespaceURIs)
				if !tagAttributesValid(value[nameEnd:end], entities, namespaces, namespaceURIs, &doc.Uncertain) || !qualifiedNameValid(name, namespaces) {
					return false
				}
				if len(stack) == 0 {
					doc.Root, doc.RootAttributes = name, value[nameEnd:end]
				}
				selfClosing := strings.HasSuffix(trimSpace(value[nameEnd:end]), "/")
				if !selfClosing {
					stack = append(stack, elementFrame{name: name, namespaces: namespaces, namespaceURIs: namespaceURIs})
				}
			}
			i = end
		}
	}
	return doc.Root != "" && len(stack) == 0
}

func elementName(value string, start, end int, closing bool) (string, int, bool) {
	if closing {
		start++
	}
	at := start
	for at < end && !strings.ContainsRune(" \t\r\n/>", rune(value[at])) {
		at++
	}
	name := value[start:at]
	return name, at, ValidName(name)
}

type namespaceScope map[string]bool

type namespaceURIScope map[string]string

type elementFrame struct {
	name          string
	namespaces    namespaceScope
	namespaceURIs namespaceURIScope
}

func trimSpace(value string) string {
	return strings.Trim(value, " \t\r\n")
}

func trimLeft(value string) string {
	return strings.TrimLeft(value, " \t\r\n")
}

func qualifiedNameValid(name string, namespaces namespaceScope) bool {
	if !ValidName(name) {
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

type attribute struct {
	name, value string
}

func nextAttribute(source string) (attribute, string, bool) {
	end := strings.IndexAny(source, " \t\r\n=")
	if end <= 0 {
		return attribute{}, "", false
	}
	name := source[:end]
	source = trimLeft(source[end:])
	if source == "" || source[0] != '=' {
		return attribute{}, "", false
	}
	source = trimLeft(source[1:])
	if len(source) < 2 || source[0] != '\'' && source[0] != '"' {
		return attribute{}, "", false
	}
	end = strings.IndexByte(source[1:], source[0])
	if end < 0 {
		return attribute{}, "", false
	}
	rest := source[end+2:]
	if rest != "" && !strings.ContainsRune(" \t\r\n", rune(rest[0])) {
		return attribute{}, "", false
	}
	return attribute{name, source[1 : end+1]}, trimLeft(rest), true
}

func (doc Document) HasRootAttribute(name string) bool {
	source := trimSpace(strings.TrimSuffix(doc.RootAttributes, "/"))
	for source != "" {
		attr, rest, ok := nextAttribute(source)
		if !ok {
			return false
		}
		if attr.name == name {
			return true
		}
		source = rest
	}
	return false
}

func tagAttributesValid(source string, entities map[string]bool, namespaces namespaceScope, namespaceURIs namespaceURIScope, uncertain *bool) bool {
	trimmed := trimSpace(source)
	if strings.HasSuffix(trimmed, "/") {
		if len(source) == 0 || source[len(source)-1] != '/' {
			return false
		}
		source = trimSpace(trimmed[:len(trimmed)-1])
	} else {
		source = trimmed
	}
	attributes := make([]attribute, 0, 4)
	seen := make(map[string]bool)
	for source != "" {
		attr, rest, ok := nextAttribute(source)
		if !ok || !ValidName(attr.name) || seen[attr.name] || strings.ContainsRune(attr.value, '<') || !attributeTextValid(attr.value, entities) {
			return false
		}
		seen[attr.name] = true
		attributes = append(attributes, attr)
		source = rest
	}
	for _, attr := range attributes {
		switch {
		case attr.name == "xmlns":
			if namespaceValueReserved(attr.value) {
				return false
			}
			namespaces[""] = true
		case strings.HasPrefix(attr.name, "xmlns:"):
			prefix := attr.name[len("xmlns:"):]
			if !ValidName(prefix) || strings.ContainsRune(prefix, ':') || prefix == "xmlns" {
				return false
			}
			if prefix == "xml" {
				if !namespaceValueMatches(attr.value) {
					return false
				}
			} else if attr.value == "" || namespaceValueReserved(attr.value) {
				return false
			}
			namespaces[prefix] = true
			if uri, known := namespaceValue(attr.value); known {
				namespaceURIs[prefix] = uri
			} else {
				delete(namespaceURIs, prefix)
			}
		}
	}
	seenExpanded := make(map[string]bool, len(attributes))
	for _, attr := range attributes {
		if attr.name == "xml:space" {
			space, known := namespaceValue(attr.value)
			if !known {
				*uncertain = true
			} else if space = trimSpace(space); space != "default" && space != "preserve" {
				return false
			}
		}
		if attr.name == "xmlns" || strings.HasPrefix(attr.name, "xmlns:") {
			continue
		}
		if !qualifiedNameValid(attr.name, namespaces) {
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

func (doc *Document) declarationValid(value string) bool {
	value = trimSpace(value)
	attributes := make(map[string]string, 3)
	for value != "" {
		attr, rest, ok := nextAttribute(value)
		if !ok {
			return false
		}
		switch attr.name {
		case "version":
			if len(attributes) != 0 {
				return false
			}
		case "encoding":
			if len(attributes) != 1 {
				return false
			}
		case "standalone":
			if len(attributes) == 0 || attr.value != "yes" && attr.value != "no" {
				return false
			}
			if _, exists := attributes["standalone"]; exists {
				return false
			}
		default:
			return false
		}
		attributes[attr.name] = attr.value
		value = rest
	}
	version := attributes["version"]
	if !strings.HasPrefix(version, "1.0") {
		return false
	}
	versionKnown := true
	for _, digit := range version[3:] {
		if digit < '0' || digit > '9' {
			versionKnown = false
			break
		}
	}
	if encoding, present := attributes["encoding"]; !versionKnown || present && !encodingValueKnown(encoding) {
		doc.Uncertain = true
	}
	return true
}

func encodingValueKnown(value string) bool {
	for _, r := range value {
		if r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || strings.ContainsRune(" ._-/:+?", r) {
			continue
		}
		return false
	}
	return true
}

const namespaceURI = "http://www.w3.org/XML/1998/namespace"

const namespaceDeclarationsURI = "http://www.w3.org/2000/xmlns/"

func namespaceValueMatches(value string) bool {
	decoded, known := namespaceValue(value)
	return !known || decoded == namespaceURI
}

func namespaceValueReserved(value string) bool {
	decoded, known := namespaceValue(value)
	return known && decoded == namespaceDeclarationsURI
}

func namespaceValue(value string) (string, bool) {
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
