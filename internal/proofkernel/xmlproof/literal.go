package xmlproof

import (
	"encoding/xml"
	"io"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/xmlscan"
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
	root, validity := scanLiteralXML(document)
	if validity != XMLLiteralValid || strings.Contains(document, "xmlns") {
		return false
	}
	xpath = trimXPathSpace(xpath)
	if xpath == "/" {
		return true
	}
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
		if part != "*" && (!xmlscan.ValidName(part) || strings.Contains(part, ":")) {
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
		if !xmlscan.NameChar(c) {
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
	_, validity := scanLiteralXML(value)
	return validity
}

func scanLiteralXML(value string) (string, XMLLiteralValidity) {
	doc, ok := xmlscan.Scan(value)
	if !ok {
		return "", XMLLiteralInvalid
	}
	if doc.Uncertain || strings.Contains(value, "<!DOCTYPE") {
		return "", XMLLiteralUnknown
	}
	if strings.ContainsRune(doc.Root, ':') || strings.Contains(doc.RootAttributes, "xmlns") {
		return "", XMLLiteralValid
	}
	return doc.Root, XMLLiteralValid
}

func InvalidXMLDocument(value string) bool { return xmlscan.Invalid(value) }

// XMLXPathSelectsDocumentRoot proves that a simple XPath selects the document root.
func XMLXPathSelectsDocumentRoot(document, xpath string) bool {
	root, validity := scanLiteralXML(document)
	if validity != XMLLiteralValid || !XMLXPathCanSelectNodes(xpath) {
		return false
	}
	xpath = trimXPathSpace(xpath)
	if xpath == "/" || xpath == "/*" {
		return true
	}
	return root != "" && xpath == "/"+root
}

// XMLXPathSelectsNoNodes proves that a simple absolute root selector cannot
// match the literal document. More complex paths remain unknown.
func XMLXPathSelectsNoNodes(document, xpath string) bool {
	root, validity := scanLiteralXML(document)
	if validity != XMLLiteralValid || !XMLXPathCanSelectNodes(xpath) {
		return false
	}
	xpath = trimXPathSpace(xpath)
	if len(xpath) < 2 || xpath[0] != '/' || strings.Contains(xpath[1:], "/") {
		return false
	}
	name := xpath[1:]
	return root != "" && xmlscan.ValidName(name) && name != root
}
