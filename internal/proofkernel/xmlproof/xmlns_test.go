package xmlproof

import "testing"

func TestXMLReservedNamespacePrefix(t *testing.T) {
	for _, document := range []string{
		`<xmlns:a/>`, `<xmlns:a><xmlns:b/></xmlns:a>`, `<xmlns:a xmlns:p='u' p:x='1'/>`,
	} {
		if got := XMLDocumentValidity(document); got != XMLLiteralValid {
			t.Errorf("document %s: validity = %v", document, got)
		}
	}
	for _, document := range []string{
		`<p:a/>`, `<xmlns:a p:x='1'/>`, `<xmlns:a xmlns:xmlns='u'/>`, `<xmlns:a xmlns:p='http://www.w3.org/2000/xmlns/'/>`,
		`<xmlns:a xmlns:p='u' xmlns:p='u'/>`, `<xmlns:a xmlns:p='u' xmlns:q='u' p:x='1' q:x='2'/>`,
	} {
		if got := XMLDocumentValidity(document); got != XMLLiteralInvalid {
			t.Errorf("document %s: validity = %v", document, got)
		}
	}
}
