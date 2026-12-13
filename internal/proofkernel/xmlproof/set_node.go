package xmlproof

import (
	"encoding/xml"
	"io"
	"strings"
)

func XMLXPathSelectsAttribute(document, xpath string) bool {
	if !ValidLiteralXMLDocument(document) || strings.Contains(document, "xmlns") {
		return false
	}
	root := xmlLiteralRootName(document)
	prefix := "/" + root + "/@"
	if root == "" || !strings.HasPrefix(xpath, prefix) {
		return false
	}
	name := strings.TrimPrefix(xpath, prefix)
	if !xmlLiteralNameValid(name) || strings.Contains(name, ":") {
		return false
	}
	decoder := xml.NewDecoder(strings.NewReader(document))
	for {
		token, err := decoder.Token()
		if err == io.EOF || err != nil {
			return false
		}
		element, ok := token.(xml.StartElement)
		if !ok {
			continue
		}
		if element.Name.Space != "" || element.Name.Local != root {
			return false
		}
		for _, attribute := range element.Attr {
			if attribute.Name.Space == "" && attribute.Name.Local == name {
				return true
			}
		}
		return false
	}
}

func XMLXPathSetNodeFails(document, xpath, value string, style int) bool {
	if !ValidLiteralXMLDocument(document) {
		return false
	}
	if style < 0 || style > 2 {
		style = 0
	}
	xpath = strings.TrimSpace(xpath)
	if xpath == "/" {
		return style != 2
	}
	if XMLXPathSelectsNonElement(document, xpath) {
		return style == 2
	}
	if XMLXPathSelectsAttribute(document, xpath) {
		return style == 2 && ValidLiteralXMLDocument(value)
	}
	return style == 0 && XMLXPathSelectsNodes(document, xpath)
}
