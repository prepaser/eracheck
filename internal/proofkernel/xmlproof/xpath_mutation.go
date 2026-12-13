package xmlproof

import (
	"encoding/xml"
	"io"
	"strings"
)

// XMLRootInnerMutation applies a literal root InnerXml replacement or append.
func XMLRootInnerMutation(document, path, content string, appendChild bool) (string, bool) {
	if !ValidLiteralXMLDocument(document) || strings.Contains(document, "xmlns") ||
		!ValidLiteralXMLDocument("<fragment>"+content+"</fragment>") {
		return "", false
	}
	if appendChild && (!ValidLiteralXMLDocument(content) || strings.Contains(content, "xmlns") || strings.TrimSpace(content) != content || !strings.HasPrefix(content, "<") || strings.HasPrefix(content, "<?") || strings.HasPrefix(content, "<!") || strings.Contains(content, "<!--") || strings.Contains(content, "<?")) {
		return "", false
	}
	decoder := xml.NewDecoder(strings.NewReader(document))
	depth, openEnd, closeStart := 0, -1, -1
	var root string
	for {
		start := int(decoder.InputOffset())
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", false
		}
		switch token := token.(type) {
		case xml.StartElement:
			if depth == 0 {
				if root != "" || token.Name.Space != "" {
					return "", false
				}
				root, openEnd = token.Name.Local, int(decoder.InputOffset())
			}
			depth++
		case xml.EndElement:
			depth--
			if depth == 0 {
				closeStart = start
			}
		}
	}
	if root == "" || path != "/"+root || openEnd < 2 || closeStart < openEnd {
		return "", false
	}
	if document[openEnd-2:openEnd] == "/>" {
		return document[:openEnd-2] + ">" + content + "</" + root + ">" + document[openEnd:], true
	}
	if appendChild {
		return document[:closeStart] + content + document[closeStart:], true
	}
	return document[:openEnd] + content + document[closeStart:], true
}
