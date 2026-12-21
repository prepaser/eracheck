package literal

import (
	"fmt"
	"strings"
	"testing"
)

func TestXMLSpaceValidity(t *testing.T) {
	for _, document := range []string{
		`<r xml:space="foo"/>`, `<r xml:space=""/>`, `<r><x xml:space="pre&#x9;serve"/></r>`,
		`<r xml:space="&amp;"/>`, `<r xml:space="&#xA0;preserve"/>`,
	} {
		if got := xmlDocumentValidity(document); got != xmlInvalid {
			t.Errorf("%q validity = %v, want invalid", document, got)
		}
	}
	for _, document := range []string{
		`<r xml:space="default"/>`, `<r xml:space=" &#x70;reserve&#10; "/>`,
		`<r xmlns:q="http://www.w3.org/XML/1998/namespace" q:space="foo"/>`,
	} {
		if got := xmlDocumentValidity(document); got != xmlValid {
			t.Errorf("%q validity = %v, want valid", document, got)
		}
	}
	for _, document := range []string{
		`<!DOCTYPE r [<!ENTITY x "preserve">]><r xml:space="&x;"/>`,
		`<!DOCTYPE r [<!ENTITY x "foo">]><r xml:space="&x;"/>`,
	} {
		if got := xmlDocumentValidity(document); got != xmlUnknown || XMLDocumentInvalid(document) {
			t.Errorf("%q validity = %v, want unknown", document, got)
		}
	}
}

func TestXMLLiteralCharactersAndVersions(t *testing.T) {
	forms := []string{"<r>%s</r>", "<r a='%s'/>", "<r><!--%s--></r>", "<r><![CDATA[%s]]></r>", "<?p %s?><r/>"}
	for _, c := range []string{"\x01", "\ufffe", "\uffff"} {
		for _, form := range forms {
			document := fmt.Sprintf(form, c)
			if got := xmlDocumentValidity(document); got != xmlInvalid {
				t.Errorf("invalid character in %q: %v", document, got)
			}
		}
	}
	for _, c := range []string{"\t", "\n", "\r", "\U0001fffe"} {
		for _, form := range forms {
			document := fmt.Sprintf(form, c)
			if got := xmlDocumentValidity(document); got != xmlValid {
				t.Errorf("valid character in %q: %v", document, got)
			}
		}
	}
	for _, document := range []string{"<r>&#xFFFE;</r>", "<r a='&#1;'/>"} {
		if got := xmlDocumentValidity(document); got != xmlValid {
			t.Errorf("valid character reference %q: %v", document, got)
		}
	}
	for _, document := range []string{"<!DOCTYPE r [<?p \x01?>]><r/>", "<!DOCTYPE r [<!ENTITY e '\uffff'>]><r/>"} {
		if got := xmlDocumentValidity(document); got != xmlInvalid {
			t.Errorf("invalid DTD character in %q: %v", document, got)
		}
	}
	for _, version := range []string{"1.0", "1.00", "1.01", "1.0000001"} {
		document := "<?xml version='" + version + "'?><r/>"
		if got := xmlDocumentValidity(document); got != xmlValid {
			t.Errorf("accepted version %q: %v", version, got)
		}
	}
	if got := xmlDocumentValidity("<?xml version='1.1'?><r/>"); got != xmlInvalid {
		t.Errorf("invalid version: %v", got)
	}
	if got := xmlDocumentValidity("<?xml version='1.0a'?><r/>"); got != xmlUnknown {
		t.Errorf("unmodeled version: %v", got)
	}
}

func TestXMLLiteralSelectionDoesNotProveUnsupportedPaths(t *testing.T) {
	for _, test := range []struct {
		path string
		want XMLSelection
	}{
		{path: "/root", want: XMLSelectionNonEmpty},
		{path: "/root/@id", want: XMLSelectionNonEmpty},
		{path: "/root/@other", want: XMLSelectionEmpty},
		{path: "/missing", want: XMLSelectionEmpty},
		{path: "\u00a0/root", want: XMLSelectionUnknown},
		{path: "/root\u00a0", want: XMLSelectionUnknown},
		{path: "/p:root", want: XMLSelectionUnknown},
		{path: "/root/@p:id", want: XMLSelectionUnknown},
		{path: "/\xff", want: XMLSelectionUnknown},
	} {
		if got := XMLPathSelection(`<!-- <root other="comment"/> --><root id="value"/>`, test.path); got != test.want {
			t.Errorf("selection for %q = %v, want %v", test.path, got, test.want)
		}
	}
}

func TestXMLPositiveValidityAcceptsSafeLiteralDTD(t *testing.T) {
	if got := xmlDocumentValidity(`<!DOCTYPE 1r><r/>`); got != xmlInvalid {
		t.Fatalf("invalid DOCTYPE validity = %v", got)
	}
	if got := xmlDocumentValidity(`<!DOCTYPE r [<!ENTITY x "ok">]><r>&x;</r>`); got != xmlValid {
		t.Fatalf("safe DTD validity = %v, want valid", got)
	}
	if XMLDocumentInvalid(`<!DOCTYPE other><root/>`) {
		t.Fatal("valid runtime DOCTYPE/root mismatch was rejected")
	}
	if got := xmlDocumentValidity(`<!DOCTYPE other><root/>`); got != xmlValid {
		t.Fatalf("DOCTYPE/root mismatch validity = %v, want valid", got)
	}
	if got := xmlDocumentValidity(`<!DOCTYPE r SYSTEM "u" [<!ENTITY x "ok">]><r>&x;</r>`); got != xmlUnknown {
		t.Fatalf("external-id DTD validity = %v, want unknown", got)
	}
	entity := `<!DOCTYPE r [<!ENTITY x "` + strings.Repeat("a", 256) + `">]><r>`
	if got := xmlDocumentValidity(entity + strings.Repeat("&x;", 1000) + `</r>`); got != xmlValid {
		t.Fatalf("bounded entity expansion validity = %v, want valid", got)
	}
	if got := xmlDocumentValidity(entity + strings.Repeat("&x;", 50000) + `</r>`); got == xmlValid {
		t.Fatal("unbounded entity expansion was proven valid")
	}
	for _, document := range []string{
		`<!-- <!DOCTYPE fake> --><!DOCTYPE r [<!ENTITY x "&x;">]><r>&x;</r>`,
		`<?xml-stylesheet href="<!DOCTYPE fake>"?><!DOCTYPE r [<!ENTITY x "&x;">]><r>&x;</r>`,
		`<!DOCTYPE r bogus [<!ENTITY x "ok">]><r>&x;</r>`,
		`<!DOCTYPE r [<!ENTITY x "ok">] garbage><r>&x;</r>`,
		"<!DOCTYPE r \u00a0 [<!ENTITY x \"ok\">]><r>&x;</r>",
		"<!DOCTYPE r [<!ENTITY x \"ok\">] \u00a0 ><r>&x;</r>",
		`<!DOCTYPE r [<!ENTITY x "100%">]><r>&x;</r>`,
		`<!DOCTYPE r [<!ENTITY x "%missing;">]><r>&x;</r>`,
		"<!DOCTYPE r [<!ENTITY x \"\ufffe\">]><r>&x;</r>",
		"<!DOCTYPE r [<!ENTITY x \"\uffff\">]><r>&x;</r>",
		"<!DOCTYPE r [<!ENTITY x \"a\x01b\">]><r>&x;</r>",
		`<!DOCTYPE r bogus><r/>`,
	} {
		if got := xmlDocumentValidity(document); got == xmlValid {
			t.Fatalf("malformed DTD validity for %q was proven valid", document)
		}
	}
	for _, document := range []string{`<r/>`, `<?xml-stylesheet type="text/xsl" href="style.xsl"?><r/>`} {
		if !XMLDocumentValid(document) {
			t.Fatalf("plain XML was not positively validated: %q", document)
		}
	}
	if !XMLDocumentInvalid(`<!DOCTYPE r [<!ENTITY x SYSTEM "u">]><r a="&x;"/>`) {
		t.Fatal("external entity in attribute was not rejected")
	}
	for _, document := range []string{
		`<!DOCTYPE r [<!ENTITY x foo>]><r/>`,
		`<!DOCTYPE r [<!ENTITY x ANY>]><r/>`,
		`<!DOCTYPE r [<!ENTITY x "ok" junk>]><r/>`,
		`<!DOCTYPE r [<!ENTITY % x "ok">%x]><r/>`,
		`<!DOCTYPE r [<!ENTITY % x "50% off">]><r/>`,
	} {
		if !XMLDocumentInvalid(document) {
			t.Fatalf("malformed entity declaration was accepted: %s", document)
		}
	}
}

func TestXMLDeclarationEncodingIsRuntimeOpaque(t *testing.T) {
	for _, encoding := range []string{"UTF/8", "UTF 8", "UTF:8", "1BAD", ""} {
		document := `<?xml version="1.0" encoding="` + encoding + `"?><root/>`
		if XMLDocumentInvalid(document) {
			t.Errorf("runtime-accepted encoding %q was rejected", encoding)
		}
		if got := xmlDocumentValidity(document); got != xmlValid {
			t.Errorf("runtime-accepted encoding %q validity = %v, want valid", encoding, got)
		}
	}
}

func TestXMLDeclarationEncodingOutsideKnownRuntimeSubsetIsUnknown(t *testing.T) {
	for _, encoding := range []string{"A<B", "A&B", "A\x00B", "A\x01B", "A\ufffeB", "A\tB", "A\nB", "A>B", "A'B"} {
		document := `<?xml version="1.0" encoding="` + encoding + `"?><root/>`
		if XMLDocumentInvalid(document) {
			t.Fatalf("encoding %q became a definite structural failure", encoding)
		}
		if got := xmlDocumentValidity(document); got != xmlUnknown {
			t.Errorf("encoding %q validity = %v, want unknown", encoding, got)
		}
	}
}

func TestXMLLiteralRuntimeAndNamespaceBoundaries(t *testing.T) {
	for _, document := range []string{
		"<root/>\u00a0",
		`<root><![CDATA[a]]>b]]></root>`,
		`<root><!--a---></root>`,
		"<root><!--\x01--></root>",
		`<root xmlns:p="urn:a" xmlns:q="urn:a" p:x="1" q:x="2"/>`,
	} {
		if !XMLDocumentInvalid(document) {
			t.Errorf("invalid XML was accepted: %q", document)
		}
	}
	if XMLDocumentInvalid(`<root xmlns:p="urn:a" xmlns:q="urn:b" p:x="1" q:x="2"/>`) {
		t.Fatal("attributes from distinct namespaces were rejected")
	}
	if XMLDocumentInvalid(`<root value="]]>"><![CDATA[x]]></root>`) {
		t.Fatal("attribute character data containing ]]> was rejected")
	}
	for _, document := range []string{`<root>&#xD800;</root>`, `<root>&#x110000;</root>`} {
		if XMLDocumentInvalid(document) {
			t.Errorf("runtime-accepted character reference was rejected: %q", document)
		}
		if got := xmlDocumentValidity(document); got != xmlUnknown {
			t.Errorf("runtime-specific character reference validity = %v, want unknown: %q", got, document)
		}
	}
}
