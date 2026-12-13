package expr

import "testing"

func TestHTMLStringLinesStalledBreakTags(t *testing.T) {
	for _, source := range []string{"<BR>", "<Br>", "<br\t>", "&#60;BR&#62;", "<BR><Br>", "<b>", "<b><i>", "<br><BR>", "<b><br>"} {
		if !HTMLStringLinesStalls(source) {
			t.Errorf("nonprogressing break tags not recognized: %q", source)
		}
	}
	for _, source := range []string{"", "<br>", "<br >", "<BR></BR>", "<BR>x", "<b a='&amp;'>", "<b><br></b>", "<b></b><br>"} {
		if HTMLStringLinesStalls(source) {
			t.Errorf("non-fixed input reported as stalled: %q", source)
		}
	}
}

func TestHTMLStringLinesMarkupUnescapesBeforeScanning(t *testing.T) {
	for _, source := range []string{`<b title="x"></b>`, `<b title='a&amp;b'></b>`, `<custom.tag></other>`, "<b\tattr></b>"} {
		if !HTMLStringLinesConsumesMarkup(source) {
			t.Fatalf("markup %q was not consumed", source)
		}
	}
	if HTMLStringLinesConsumesMarkup(`<b title='a>b'></b>`) {
		t.Fatal("raw tag scan treated a quote-contained greater-than as markup")
	}
	if HTMLStringLinesConsumesMarkup(`<b title='a&lt;b'></b>`) {
		t.Fatal("encoded nested tag was treated as pure markup")
	}
}

func TestHTMLStringLinesMarkupNativeNumericReferences(t *testing.T) {
	for _, source := range []string{
		`&#x+0x3c;b&#x+3e;&#x3c;/b&#x3e;`,
		`&#+60;b&#62;&#60;/b&#62;`,
	} {
		if !HTMLStringLinesConsumesMarkup(source) {
			t.Errorf("native numeric references in %q were not decoded", source)
		}
	}
	for _, source := range []string{`&#x-0;`, `&#x0x+3c;b&gt;`} {
		if HTMLStringLinesConsumesMarkup(source) {
			t.Errorf("invalid numeric references in %q were decoded", source)
		}
	}
}
