package xmlproof

import (
	"fmt"
	"testing"
)

func TestXMLSpaceValidity(t *testing.T) {
	for _, document := range []string{
		`<r xml:space="foo"/>`, `<r xml:space=""/>`, `<r><x xml:space="pre&#x9;serve"/></r>`,
		`<r xml:space="&amp;"/>`, `<r xml:space="&#xA0;preserve"/>`,
	} {
		if got := XMLDocumentValidity(document); got != XMLLiteralInvalid {
			t.Errorf("%q validity = %v, want invalid", document, got)
		}
	}
	for _, document := range []string{
		`<r xml:space="default"/>`, `<r xml:space=" &#x70;reserve&#10; "/>`,
		`<r xmlns:q="http://www.w3.org/XML/1998/namespace" q:space="foo"/>`,
	} {
		if got := XMLDocumentValidity(document); got != XMLLiteralValid {
			t.Errorf("%q validity = %v, want valid", document, got)
		}
	}
	for _, document := range []string{
		`<!DOCTYPE r [<!ENTITY x "preserve">]><r xml:space="&x;"/>`,
		`<!DOCTYPE r [<!ENTITY x "foo">]><r xml:space="&x;"/>`,
	} {
		if got := XMLDocumentValidity(document); got != XMLLiteralUnknown || InvalidXMLDocument(document) {
			t.Errorf("%q validity = %v, want unknown", document, got)
		}
	}
}

func TestXMLLiteralCharactersAndVersions(t *testing.T) {
	forms := []string{"<r>%s</r>", "<r a='%s'/>", "<r><!--%s--></r>", "<r><![CDATA[%s]]></r>", "<?p %s?><r/>"}
	for _, c := range []string{"\x01", "\ufffe", "\uffff"} {
		for _, form := range forms {
			document := fmt.Sprintf(form, c)
			if got := XMLDocumentValidity(document); got != XMLLiteralInvalid {
				t.Errorf("invalid character in %q: %v", document, got)
			}
		}
	}
	for _, c := range []string{"\t", "\n", "\r", "\U0001fffe"} {
		for _, form := range forms {
			document := fmt.Sprintf(form, c)
			if got := XMLDocumentValidity(document); got != XMLLiteralValid {
				t.Errorf("valid character in %q: %v", document, got)
			}
		}
	}
	for _, document := range []string{"<r>&#xFFFE;</r>", "<r a='&#1;'/>"} {
		if got := XMLDocumentValidity(document); got != XMLLiteralValid {
			t.Errorf("valid character reference %q: %v", document, got)
		}
	}
	for _, document := range []string{"<!DOCTYPE r [<?p \x01?>]><r/>", "<!DOCTYPE r [<!ENTITY e '\uffff'>]><r/>"} {
		if got := XMLDocumentValidity(document); got != XMLLiteralInvalid {
			t.Errorf("invalid DTD character in %q: %v", document, got)
		}
	}
	for _, version := range []string{"1.0", "1.00", "1.01", "1.0000001"} {
		document := "<?xml version='" + version + "'?><r/>"
		if got := XMLDocumentValidity(document); got != XMLLiteralValid {
			t.Errorf("accepted version %q: %v", version, got)
		}
	}
	if got := XMLDocumentValidity("<?xml version='1.1'?><r/>"); got != XMLLiteralInvalid {
		t.Errorf("invalid version: %v", got)
	}
	if got := XMLDocumentValidity("<?xml version='1.0a'?><r/>"); got != XMLLiteralUnknown {
		t.Errorf("unmodeled version: %v", got)
	}
}

func TestLiteralXMLValidators(t *testing.T) {
	for _, value := range []string{"", "<", "<d>", "<a></b>", "hello", "<!--", "<![CDATA[x]]><d/>"} {
		if !InvalidXMLDocument(value) {
			t.Errorf("malformed XML %q was accepted", value)
		}
	}
	for _, value := range []string{
		`<d/>`, `<a />`, `<?xml version="1.0"?><d/>`, `<?xml version='1.0' encoding='utf-8'?><d/>`, `<a:b xmlns:a='u' a:c='x'/>`,
		`<a·b/>`, `<a·b/>`, `<℮/>`, `<ↀ/>`, `<ↁ/>`, `<ↂ/>`, `<a۞/>`,
		`<〇/>`, `<〡/>`, "<a\u06dd/>",
		`<!DOCTYPE d [<!ELEMENT d (#PCDATA)><!ENTITY x "y">]><d>&x;</d>`,
		`<!DOCTYPE d [<!ENTITY α 'ok'>]><d>&α;</d>`,
		`<!DOCTYPE d [<!ENTITY 日本 'ok'>]><d>&日本;</d>`,
		`<!DOCTYPE d [<!ENTITY 〇 'ok'>]><d>&〇;</d>`,
		`<!DOCTYPE r [<!ENTITY % defs "<!ENTITY name 'ok'>">%defs;]><r>&name;</r>`,
		`<!DOCTYPE p:r [<!ATTLIST p:r xmlns:p CDATA 'urn:test'>]><p:r/>`,
		`<!DOCTYPE p:r [<!ENTITY % ns "<!ATTLIST p:r xmlns:p CDATA 'urn:test'>">%ns;]><p:r/>`,
		`<!DOCTYPE r [<!-- [ -->]><r/>`,
		`<!DOCTYPE r [<?pi [ ?>]><r/>`,
		`<!DOCTYPE r [<?pi ' ?>]><r/>`,
		`<!DOCTYPE r [<?pi ]> ?>]><r/>`,
		`<!DOCTYPE r [<?pi ' ?><!ENTITY x 'ok'>]><r>&x;</r>`,
		`<!DOCTYPE d [<!ENTITY x SYSTEM "resource">]><d/>`,
		`<!DOCTYPE d [<!NOTATION n SYSTEM "notation"><!ENTITY x SYSTEM "resource" NDATA n>]><d/>`,
		"<!DOCTYPE d [<!ENTITY a\u0300 'ok'><!ENTITY a·b 'ok'>]><d>&a\u0300;&a·b;</d>",
		`<!-- before --><d><![CDATA[<x>&bad;]]></d><?after?>`,
	} {
		if InvalidXMLDocument(value) {
			t.Errorf("valid XML %q was rejected", value)
		}
	}
	for _, value := range []string{"", "/[", `/d[@id='x'`, `/d)`} {
		if !InvalidXMLXPath(value) {
			t.Errorf("malformed XPath %q was accepted", value)
		}
	}
	for _, value := range []string{`/d[@id='x']`, `/d[@id="x"]`, `/d[@id='a::b']`, `/d[*]`, `/d[grand]`, `/d[fooand]`, `/d[div]`, `/d[mod]`, `/d[and]`, `child::d`, `//d/text()`,
		`/d[child/*]`, `/d[child / *]`, `/d[foo-]`, `/d[@foo-]`, `/d[child::foo-]`, `/d[foo + *]`, `/d[foo | *]`, `/d[foo// *]`, `/d[/]`, `/d[foo = /]`, `/d[名and]`,
		`/d[/*]`, `/d[/ *]`, `/d[foo = /*]`, `/d[/div]`, `/d[/and]`, `/d[/or]`, `/d[/mod]`, `/d[foo = /div]`, `/r | id('[')`, `id('a[b')`,
		`/d[foo //bar]`,
	} {
		if InvalidXMLXPath(value) {
			t.Errorf("valid XPath %q was rejected", value)
		}
	}
}

func TestXMLXPathSelectsDocumentRoot(t *testing.T) {
	document := `<?xml version="1.0"?><!--x--><root><child/></root>`
	for _, path := range []string{"/", "/*", "/root"} {
		if !XMLXPathSelectsDocumentRoot(document, path) {
			t.Errorf("root path %q was not selected", path)
		}
	}
	for _, path := range []string{"/child", "/missing", "["} {
		if XMLXPathSelectsDocumentRoot(document, path) {
			t.Errorf("non-root path %q was selected", path)
		}
	}
	if XMLXPathSelectsDocumentRoot("<", "/root") {
		t.Fatal("malformed document selected a root")
	}
	for _, document := range []string{`<root xmlns="urn:x"/>`, `<p:root xmlns:p="urn:x"/>`} {
		if XMLXPathSelectsDocumentRoot(document, "/root") || XMLXPathSelectsDocumentRoot(document, "/p:root") {
			t.Fatalf("namespaced document %q selected an unbound XPath root", document)
		}
	}
}

func TestXMLXPathSelectsNoNodes(t *testing.T) {
	if !XMLXPathSelectsNoNodes("<root/>", "/missing") {
		t.Fatal("mismatched root selector was not proven empty")
	}
	for _, xpath := range []string{"/root", "/*", "/root/child", "//missing"} {
		if XMLXPathSelectsNoNodes("<root/>", xpath) {
			t.Fatalf("selector %q was incorrectly proven empty", xpath)
		}
	}
	if XMLXPathSelectsNoNodes("<!DOCTYPE root><root/>", "/missing") {
		t.Fatal("unsupported DTD document produced a selection proof")
	}
}

func TestXMLXPathCanSelectNodes(t *testing.T) {
	for _, xpath := range []string{
		"/root", "/r", "/root/child", "/missing", "//child", "child::root", "@id", ".", "..",
	} {
		if !XMLXPathCanSelectNodes(xpath) {
			t.Errorf("node-set XPath %q was rejected", xpath)
		}
	}
	for _, xpath := range []string{
		"count(/root)", "string(/root)", "false()", "1", "'text'", "/root/p:child", "/root/",
		"/root//", "child::", "\u00a0/root", "/root\u00a0", "/root[count(child)=1] | count(/root)", "/\xff",
	} {
		if XMLXPathCanSelectNodes(xpath) {
			t.Errorf("non-node-set or unsupported XPath %q was accepted", xpath)
		}
	}
}

func TestXMLDeclarationEncodingIsRuntimeOpaque(t *testing.T) {
	for _, encoding := range []string{"UTF/8", "UTF 8", "UTF:8", "1BAD", ""} {
		document := `<?xml version="1.0" encoding="` + encoding + `"?><root/>`
		if InvalidXMLDocument(document) {
			t.Errorf("runtime-accepted encoding %q was rejected", encoding)
		}
		if got := XMLDocumentValidity(document); got != XMLLiteralValid {
			t.Errorf("runtime-accepted encoding %q validity = %v, want valid", encoding, got)
		}
	}
}

func TestXMLDeclarationEncodingOutsideKnownRuntimeSubsetIsUnknown(t *testing.T) {
	for _, encoding := range []string{"A<B", "A&B", "A\x00B", "A\x01B", "A\ufffeB", "A\tB", "A\nB", "A>B", "A'B"} {
		document := `<?xml version="1.0" encoding="` + encoding + `"?><root/>`
		if InvalidXMLDocument(document) {
			t.Fatalf("encoding %q became a definite structural failure", encoding)
		}
		if got := XMLDocumentValidity(document); got != XMLLiteralUnknown {
			t.Errorf("encoding %q validity = %v, want unknown", encoding, got)
		}
	}
}

func TestLiteralXMLValidityDoesNotTreatUnsupportedDTDAsPositive(t *testing.T) {
	if got := XMLDocumentValidity(`<!DOCTYPE 1r><r/>`); got != XMLLiteralInvalid {
		t.Fatalf("invalid doctype name validity = %v", got)
	}
	if InvalidXMLDocument(`<!DOCTYPE other><root/>`) {
		t.Fatal("valid runtime DOCTYPE/root mismatch was rejected")
	}
	if got := XMLDocumentValidity(`<!DOCTYPE other><root/>`); got != XMLLiteralUnknown {
		t.Fatalf("DOCTYPE/root mismatch validity = %v, want unknown", got)
	}
	if !InvalidXMLDocument(`<!DOCTYPE d [<!-- x--y -->]><d/>`) {
		t.Fatal("invalid DTD comment was accepted")
	}
	if got := XMLDocumentValidity(`<!DOCTYPE r [<!ENTITY x "ok">]><r>&x;</r>`); got != XMLLiteralUnknown {
		t.Fatalf("DTD validity = %v, want unknown", got)
	}
	for _, document := range []string{`<r/>`, `<?xml-stylesheet type="text/xsl" href="style.xsl"?><r/>`} {
		if !ValidLiteralXMLDocument(document) {
			t.Fatalf("plain literal XML was not positively validated: %q", document)
		}
	}
}

func TestLiteralXMLRuntimeBoundaries(t *testing.T) {
	for _, document := range []string{
		"<root/>\u00a0",
		`<root><![CDATA[a]]>b]]></root>`,
		`<root><!--a---></root>`,
		"<root><!--\x01--></root>",
		`<root xmlns:p="urn:a" xmlns:q="urn:a" p:x="1" q:x="2"/>`,
	} {
		if !InvalidXMLDocument(document) {
			t.Errorf("invalid XML was accepted: %q", document)
		}
	}
	if InvalidXMLDocument(`<root xmlns:p="urn:a" xmlns:q="urn:b" p:x="1" q:x="2"/>`) {
		t.Fatal("attributes from distinct namespaces were rejected")
	}
	if InvalidXMLDocument(`<root value="]]>"><![CDATA[x]]></root>`) {
		t.Fatal("attribute character data containing ]]> was rejected")
	}
	for _, document := range []string{`<root>&#xD800;</root>`, `<root>&#x110000;</root>`} {
		if InvalidXMLDocument(document) {
			t.Errorf("runtime-accepted character reference was rejected: %q", document)
		}
		if got := XMLDocumentValidity(document); got != XMLLiteralUnknown {
			t.Errorf("runtime-specific character reference validity = %v, want unknown: %q", got, document)
		}
	}
}

func TestLiteralXMLValidatorsRejectDeclarationsNamespacesAndCDATA(t *testing.T) {
	for _, value := range []string{"<?xml?><a/>", "<?XML version='1.0'?><a/>", "<?xml version='1.1'?><a/>", "<?xml encoding='utf-8'?><a/>", "<?xml standalone='yes' version='1.0'?><a/>", "<?xml version='1.0'encoding='utf-8'?><a/>", "<?xml version='1.0' standalone='yes' encoding='utf-8'?><a/>", "<?1?><a/>", "<?a:b?><a/>", "<!--c--><?xml version='1.0'?><a/>", "<xml:r xmlns:xml='urn:wrong'/>", "<xml:r xmlns:xml='urn:&amp;wrong'/>", "<xmlns:r xmlns:xmlns='urn:wrong'/>", "<p:r xmlns:p=''/>", "<r a='x'b='y'/>", "<a:b/>", "<a:b:c/>", "<a><![CDATA[\x01]]></a>"} {
		if !InvalidXMLDocument(value) {
			t.Errorf("invalid XML %q was accepted", value)
		}
	}
	for _, value := range []string{"<Ⅰ/>", "<\u200c/>", "<Ϳ/>", "<𐀀/>", "<a゛/>", "<ª/>", "<Ĳ/>", "<aª/>", `<!DOCTYPE r [<!ELEMENT r ANY>]><p:x/>`} {
		if !InvalidXMLDocument(value) {
			t.Errorf("invalid native XML name %q was accepted", value)
		}
	}
	for _, value := range []string{"<xml:r xmlns:xml='http://www.w3.org/XML/1998/namespace'/>", "<xml:r xmlns:xml='http://www.w3.org/XML/1998/namespac&#101;'/>", "<r xmlns=''/>", "<r xmlns='http://www.w3.org/XML/1998/namespace'/>"} {
		if InvalidXMLDocument(value) {
			t.Errorf("valid namespace XML %q was rejected", value)
		}
	}
}

func TestLiteralXMLValidatorsRejectLexicalFailures(t *testing.T) {
	for _, value := range []string{`<a b=>`, `<1/>`, `<a/ >`, `<a x='y' / >`, "<a/ \n>", `<a>&bad;</a>`, `<a><!-- a--b --></a>`, `<a x="y" x="z"/>`, `<!DOCTYPE d [<?pi [>]><d/>`, `<!DOCTYPE d [ ] <?pi?>><d/>`, `<!DOCTYPE d [<!ENTITY x> ]><d>&x;</d>`, `<!DOCTYPE d [<!ENTITY x foo>]><d>&x;</d>`, `<!DOCTYPE d [<!ENTITY x ANY>]><d>&x;</d>`, `<!DOCTYPE d [<!ENTITY x "ok" junk>]><d>&x;</d>`, `<!DOCTYPE d [<!ENTITY x "ok" NDATA n>]><d>&x;</d>`, `<!DOCTYPE d [<!ENTITY x SYSTEM "resource" junk>]><d/>`, `<!DOCTYPE d [<!ENTITY % x foo>]><d/>`, `<!DOCTYPE d [<!ENTITY % x "ok" junk>]><d/>`, `<!DOCTYPE d [<!ENTITY % x "ok">%x]><d/>`, `<!DOCTYPE d [<!ENTITY % x "50% off">]><d/>`, `<!DOCTYPE d [<!ENTITY % x "bad">%x<]><d/>`, `<!DOCTYPE d [<!ENTITY % x "bad">%x; <!ENTITY y foo>]><d/>`, `<!DOCTYPE d [<!ENTITY α 'ok'>]><d>&β;</d>`, `<!DOCTYPE d [<!ENTITY a:b 'ok'>]><d>&a:b;</d>`} {
		if !InvalidXMLDocument(value) {
			t.Errorf("invalid XML %q was accepted", value)
		}
	}
	for _, value := range []string{`/d[@id =]`, `/d::x`, `//`, `/d[foo -]`, `/d[foo *]`, `/d[foo/**]`, `/d[foo and]`, `/d[foo//]`, `/d[1 -]`, `/d[1 *]`, `/d[child/]`, `/d[/* +]`, `/d[/div +]`, `/d[/div/]`, `id('[')/r[]`, `/d[foo /// *]`, `/d[foo / / *]`, `/d[foo///bar]`, `/d[///]`} {
		if !InvalidXMLXPath(value) {
			t.Errorf("invalid XPath %q was accepted", value)
		}
	}
}

func TestXPathPredicateInvalidArguments(t *testing.T) {
	for _, test := range []struct {
		xpath   string
		invalid bool
	}{
		{`/r/x[not()]`, true},
		{`/r/x[count( )]`, true},
		{`/r/x[foo(,)]`, true},
		{`/r/x[1,2]`, true},
		{`/r/x[1 2]`, true},
		{`/r/x[not(@a)]`, false},
		{`/r/x[count(child::*) > 0]`, false},
		{`/r/x[@a='not()']`, false},
		{`/r/x[concat('a','b')='ab']`, false},
	} {
		if got := InvalidXMLXPath(test.xpath); got != test.invalid {
			t.Errorf("%q invalid = %t, want %t", test.xpath, got, test.invalid)
		}
	}
}
