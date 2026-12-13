package literal

import "testing"

func TestMethodStringRegexValidation(t *testing.T) {
	for _, pattern := range []string{
		`a*[a-z]*`, `a+[a-z]+`, `\d+?[^x]+?`, `\p{L}*?[a-z]+?`,
		`(?<name>word)\k<name>`, `(?<1>a)\k<1>`, `(?<42>a)`, `(?<2147483647>a)`, `a\k<0>`, `(?<١a>a)`, "(?<a\u200c>a)\\k<a\u200c>", "(?<a\u200d>a)\\k<a\u200d>", `(?x) word # comment
	word`, `(?x) # )
	word`, `(?x:a)(?-x:#)`, `(?<open>a)(?<-open>b)`, `(?<-open>b)(?<open>a)`, `\k<a>(?<a>x)`, `(?'open'o)(?'-open'c)`, `(?<é>word)\k<é>`, `(?<名>word)\k<名>`, "(?<á>word)\\k<á>", `\0`, `\12`, `(a)\1`, `(a)(b)\2`, `(?<a>a)\1`, `(a)(?(1)yes|no)`, `(?<1>a)(?(1)yes|no)`, `(?(0)yes|no)`, `(a)\k<1>`, `(?<42>a)(b)\k<1>`, `(?<a>a)(?<1>b)\k<2>`, `(?<a>a)(?<b>b)(?<2>x)\k<3>`, `(?n)(?<a>a)\k<1>`, `(?(name)yes|no)`, `(?(?=(a))a|b)`, `((a(?x)b)#)`, `[a-z-[aeiou]]`, `[^^]`, `(?#ignored [)`, `\c@`, `\c[`, `\c]`, `\c^`, `\c_`, `\c\`, `\—`, `\ः`, `\⃝`,
		`\p{L}`, `\p{IsBasicLatin}`, `\p{IsMongolian}`, `\p{IsArrows}`, `\P{IsBoxDrawing}`, `[\p{IsGeometricShapes}]`, `\p{IsGreekandCoptic}`, `\p{IsHighSurrogates}`, `[😀-\uFFFF]`,
		`[\t-\n]`, `[\a-\b]`, `(?ix)# [z-a]`, "(?x:# [z-a]\n)",
	} {
		if RegexInvalid(pattern) {
			t.Errorf("valid .NET regex %q was rejected", pattern)
		}
	}
	for _, pattern := range []string{`a(?#ignored)*`, `[a-z]`, `[a-]`} {
		if RegexInvalid(pattern) {
			t.Errorf("valid regex %q was rejected", pattern)
		}
	}
	for _, pattern := range []string{`\[z-a\]`, `[a\-z]`, `[a\]b]`, `[a\[b]`, `[a\^b]`, `[a\.b]`, `[a\,b]`, `(?# [z-a])a`, "(?x)# [z-a]\na"} {
		if RegexInvalid(pattern) {
			t.Errorf("valid regex %q was rejected", pattern)
		}
	}
	for _, pattern := range []string{`[a-z-[aeiou]`, `[^]`, `[a-\-b]`, `[\r-\t]`, `\p{IsBogus}`, `\p{IsArabicExtended-A}`, `(?'0'a)`, `(?'01'a)`, `(?'a-'x)`, `[😀-😁]`} {
		if !RegexInvalid(pattern) {
			t.Errorf("malformed regex %q was accepted", pattern)
		}
	}
	if !RegexInvalid(`[z-a]`) {
		t.Fatal("reversed regex range was accepted")
	}
	for _, value := range []rune{0x00ad, 0x200b, 0x2060, 0xfeff} {
		if RegexInvalid(`\` + string(value)) {
			t.Errorf("valid .NET regex escape for U+%04X was rejected", value)
		}
	}
	for _, value := range []rune{0x10400, 0x10ca0, 0x1d7d8, 0x1f130} {
		if RegexInvalid(`\` + string(value)) {
			t.Errorf("valid .NET supplementary regex escape for U+%04X was rejected", value)
		}
	}
	for _, pattern := range []string{`*`, `a++`, `[a-z]**`, `a{2,1}`, `\q`, `\١`, `\́`, "\\\u200c", "\\\u200d", `\＿`, `(`, `[`, `\`, `\1`, `\2`, `\8`, `\9`, `(?<0>a)`, `(?<01>a)`, `(?<0a>a)`, `(?<2147483648>a)`, "(?<a\u093e>a)", `(?q)`, `(?imq)a`, `(?-q)a`, `(?im-z)a`, `(?i)*`, `a(?i)*`, `(?#x)*`, `\p{Bogus}`, `\p{Letter}`, `\p{IsBogus-A}`, `\k<foo-bar>`, `\k<missing>`, `(?<-missing>a)`, `(?<-1>x)`, `(?<a-missing>a)`, `(?n)(a)\k<1>`, `(?<42>a)(b)\k<2>`, `(?<1>a)(b)\k<2>`, `(?(1)yes|no)`, `(?(2)yes|no)`, `(?(01)yes|no)`, `a\k<01>`, `a\k<2147483648>`} {
		if !RegexInvalid(pattern) {
			t.Errorf("malformed .NET regex %q was accepted", pattern)
		}
	}
}

func TestMalformedHTMLString(t *testing.T) {
	for _, source := range []string{"<", "<b>", "<b>x</i>", "<unknown>", "<button bad></button>", "<button pos='bad'>x</button>", "<button title='&bad;'>x</button>", "<font>x</font>", "<font bad='x'>x</font>", "<font color=''>x</font>", "<font color='transparent'>x</font>", "<font color='FFF'>x</font>", "<font color='#GGG'>x</font>", "<font color='#1000000'>x</font>", "<p align='bad'>x</p>", "<p align='left'>x</p>\ny", "<img>", "<img src='x' width='bad'>", "<shape>", "<shape type='rect' param='bad'>", "<shape type='rect' param='1' color='#1000000'>", "x<nobr>y</nobr>", "x<br><nobr>y</nobr>", "<nobr>x</nobr>\ny", "x<div size='10,10'>q<nobr>y</nobr></div>", "x<div size='10,10'>q<p align='left'>y</p></div>", "<div width='bad' height='10'>x</div>", "<div width='10' height='10' display='bad'>x</div>", "<div width='10' height='10' color='#GG'>x</div>", "<div width='10' height='10' bcolor='transparent'>x</div>", "<div width='10' height='10' bcolor='1,2'>x</div>", "<div width='10' height='10' bcolor='1,2,3,4,5'>x</div>", "<div size='bad,10'>x</div>", "<div rect='0,0,bad,10'>x</div>", "<div size='10,10'><div size='1,1'>x</div></div>", "&bad;"} {
		if !HTMLInvalid(source) {
			t.Errorf("malformed HTML %q was accepted", source)
		}
	}
	for _, source := range []string{"plain", "\n<nobr>x", "<b>x</b>", "<b><i>x</b></i>", "<p align='left'>x", "<p align='left'>x</p>\n", "<p align='left'>x</p>y\n", "<p align='left'>x</p>y<b>z</b>", "<nobr>x", "<nobr>x</nobr>\n", "<nobr>x</nobr>y\n", "<nobr>x</nobr>y<b>z</b>", "x<div size='10,10'><nobr>y</nobr></div>", "x<div size='10,10'><p align='left'>y</p></div>", "<clearbutton>x", "<clearbutton notooltip='true' notooltip='false'>x", "<br>", "<nobr><button pos='1'>x</button></nobr>", "<button title='a\\'b'>x</button>", "<nobr><button title='a'\u3000pos='1'>x</button></nobr>", "<font face='x'>x</font>", "<font color='#FFF'>x</font>", "<font color='#+0xFFF'>x</font>", "<font color='red'>x</font>", "<div width='10' height='10' bcolor='red,blue'>x</div>", "<div width='10' height='10' display='relative'>x</div>", "<div color='red' width='10' height='10'>x</div>", "<div size='10,10'>x</div>", "<div rect='0,0,10,10'>x</div>", "<img src='x'>", "<img src='x' width='10px'>", "<shape type='rect' param='1,2,3,4'>", "<shape type='rect' param='1px,2'>", "<shape type='rect' param='1' color='red'>", "a &amp; b", "&lt;b&gt;", "<b>&lt;</b>", "<!-- comment -->", "<!-- > comment -->"} {
		if HTMLInvalid(source) {
			t.Errorf("valid HTML %q was rejected", source)
		}
	}
}

func TestMethodStringLiteralValidators(t *testing.T) {
	for _, source := range []string{"<button><button></button></button>", "<button><nonbutton></nonbutton></button>"} {
		if !HTMLInvalid(source) {
			t.Errorf("nested button markup %q was accepted", source)
		}
	}
	for _, format := range []string{"Q", "Q2"} {
		if !NumericFormatInvalid(format, "common") {
			t.Errorf("invalid numeric format %q was accepted", format)
		}
	}
	for _, format := range []string{"", "D", "D2", "x4", "R", "R2", "#,##0", "'Q'", "abc", "Ж", "Ж2"} {
		if NumericFormatInvalid(format, "common") {
			t.Errorf("valid numeric format %q was rejected", format)
		}
	}
	if NumericFormatInvalid("B2", "emuera-em") || !NumericFormatInvalid("B2", "emuera-1824") || NumericFormatInvalid("B2", "common") ||
		NumericFormatInvalid("R2", "emuera-em") || !NumericFormatInvalid("R2", "emuera-1824") || NumericFormatInvalid("R2", "common") {
		t.Fatal("runtime-specific numeric format selector did not follow runtime profile")
	}
	if !NumericFormatInvalid("D1000000000", "emuera-em") || NumericFormatInvalid("D999999999", "emuera-em") {
		t.Fatal("net10 numeric format precision bound was not enforced")
	}
	for _, template := range []string{"{", "%", `\`, "{value}", `%TOSTR(1, "%")%`, `%TOSTR(N%2)%`, `%TOSTR(3%2)%`, `\{literal\}`} {
		wantInvalid := template == "{" || template == "%" || template == `\`
		if StringTemplateInvalid(template) != wantInvalid {
			t.Errorf("template %q invalid = %v, want %v", template, !wantInvalid, wantInvalid)
		}
	}
	for _, template := range []string{"{}", "%%", "{ \t}", "{1,2,FOO}", "{1,2,LEFT,3}", `\@0?{1,2,FOO}#ok\@`} {
		if !StringTemplateInvalid(template) {
			t.Errorf("invalid formatted field %q was accepted", template)
		}
	}
	for _, template := range []string{"{1}", "%VALUE%", "{1,2,LEFT}", "{1,2,right}", "{1,2,}", `\@0?{1}#ok\@`} {
		if StringTemplateInvalid(template) {
			t.Errorf("valid formatted field %q was rejected", template)
		}
	}
	for _, document := range []string{"<", "<d", "<d>", "<a></b>", "hello", "<!--", "<![CDATA[x]]><d/>"} {
		if !XMLDocumentInvalid(document) {
			t.Errorf("malformed XML %q was accepted", document)
		}
	}
	for _, document := range []string{"<?xml?><a/>", "<?XML version='1.0'?><a/>", "<?xml version='1.1'?><a/>", "<?xml encoding='utf-8'?><a/>", "<?xml standalone='yes' version='1.0'?><a/>", "<?xml version='1.0'encoding='utf-8'?><a/>", "<?xml version='1.0' standalone='yes' encoding='utf-8'?><a/>", "<?1?><a/>", "<?a:b?><a/>", "<!--c--><?xml version='1.0'?><a/>", "<xml:r xmlns:xml='urn:wrong'/>", "<xml:r xmlns:xml='urn:&amp;wrong'/>", "<xmlns:r xmlns:xmlns='urn:wrong'/>", "<p:r xmlns:p=''/>", "<r a='x'b='y'/>", "<r/ >", "<r x='y' / >", "<r/ \n>", "<a:b/>", "<a:b:c/>", "<a><![CDATA[\x01]]></a>", "<!DOCTYPE d [<?pi [><d/>", "<!DOCTYPE d [ ] <?pi?>><d/>", "<!DOCTYPE d [<!ENTITY x> ]><d>&x;</d>", "<!DOCTYPE d [<!ENTITY x foo>]><d>&x;</d>", "<!DOCTYPE d [<!ENTITY x \"ok\" junk>]><d>&x;</d>", "<!DOCTYPE d [<!ENTITY x \"ok\" NDATA n>]><d>&x;</d>", "<!DOCTYPE d [<!ENTITY % x \"bad\">]><d>&bad;</d>"} {
		if !XMLDocumentInvalid(document) {
			t.Errorf("invalid XML %q was accepted", document)
		}
	}
	for _, document := range []string{"<Ⅰ/>", "<\u200c/>", "<Ϳ/>", "<𐀀/>", "<a゛/>", "<ª/>", "<Ĳ/>", "<aª/>", `<!DOCTYPE r [<!ELEMENT r ANY>]><p:x/>`} {
		if !XMLDocumentInvalid(document) {
			t.Errorf("invalid native XML name %q was accepted", document)
		}
	}
	for _, document := range []string{
		`<d/>`, `<a />`, `<?xml version="1.0"?><d/>`, `<?xml version='1.0' encoding='utf-8'?><d/>`, `<a:b xmlns:a='u' a:c='x'/>`,
		`<a·b/>`, `<a·b/>`, `<℮/>`, `<ↀ/>`, `<ↁ/>`, `<ↂ/>`, `<a۞/>`,
		`<〇/>`, `<〡/>`, "<a\u06dd/>",
		`<!DOCTYPE d [<!ELEMENT d (#PCDATA)><!ENTITY x "y">]><d>&x;</d>`,
		`<!DOCTYPE d [<!ENTITY α 'ok'>]><d>&α;</d>`,
		`<!DOCTYPE d [<!ENTITY 日本 'ok'>]><d>&日本;</d>`,
		`<!DOCTYPE d [<!ENTITY 〇 'ok'>]><d>&〇;</d>`,
		`<!DOCTYPE r [<!ENTITY % defs "<!ENTITY name 'ok'>">%defs;]><r>&name;</r>`,
		"<!DOCTYPE d [<!ENTITY a\u0300 'ok'><!ENTITY a·b 'ok'>]><d>&a\u0300;&a·b;</d>",
		`<!DOCTYPE p:r [<!ATTLIST p:r xmlns:p CDATA 'urn:test'>]><p:r/>`,
		`<!DOCTYPE r [<!ATTLIST r xmlns:p CDATA 'urn:test'>]><r><p:child/></r>`,
		`<!DOCTYPE p:r [<!ENTITY % ns "<!ATTLIST p:r xmlns:p CDATA 'urn:test'>">%ns;]><p:r/>`,
		`<!DOCTYPE r [<!-- [ -->]><r/>`,
		`<!DOCTYPE r [<?pi [ ?>]><r/>`,
		`<!DOCTYPE r [<?pi ' ?>]><r/>`,
		`<!DOCTYPE r [<?pi ]> ?>]><r/>`,
		`<!DOCTYPE r [<?pi ' ?><!ENTITY x 'ok'>]><r>&x;</r>`,
		`<!DOCTYPE d [<!ENTITY x SYSTEM "resource">]><d/>`,
		`<!DOCTYPE d [<!NOTATION n SYSTEM "notation"><!ENTITY x SYSTEM "resource" NDATA n>]><d/>`,
		`<!-- before --><d><![CDATA[<x>&bad;]]></d><?after?>`,
	} {
		if XMLDocumentInvalid(document) {
			t.Errorf("valid .NET XML %q was rejected", document)
		}
	}
	for _, document := range []string{"<xml:r xmlns:xml='http://www.w3.org/XML/1998/namespace'/>", "<xml:r xmlns:xml='http://www.w3.org/XML/1998/namespac&#101;'/>", "<r xmlns=''/>", "<r xmlns='http://www.w3.org/XML/1998/namespace'/>"} {
		if XMLDocumentInvalid(document) {
			t.Errorf("valid namespace XML %q was rejected", document)
		}
	}
	for _, xpath := range []string{`/d[ @id='x' ]`, `/d[@id="x"]`, `/d[@id='a::b']`, `/d[*]`, `/d[grand]`, `/d[fooand]`, `/d[div]`, `/d[mod]`, `/d[and]`, `child::d`, `//d/text()`,
		`/d[child/*]`, `/d[child / *]`, `/d[foo-]`, `/d[@foo-]`, `/d[child::foo-]`, `/d[foo + *]`, `/d[foo | *]`, `/d[foo// *]`, `/d[/]`, `/d[foo = /]`, `/d[名and]`, `/r | id('[')`, `id('a[b')`,
		`/d[/*]`, `/d[/ *]`, `/d[foo = /*]`, `/d[/div]`, `/d[/and]`, `/d[/or]`, `/d[/mod]`, `/d[foo = /div]`,
		`/d[foo //bar]`,
	} {
		if XPathInvalid(xpath) {
			t.Errorf("valid XPath %q was rejected", xpath)
		}
	}
	for _, xpath := range []string{"", "/[", `/d[@id='x'`, `/d)`, `/d[foo -]`, `/d[foo *]`, `/d[foo/**]`, `/d[foo and]`, `/d[foo//]`, `/d[1 -]`, `/d[1 *]`, `/d[child/]`, `/d[/* +]`, `/d[/div +]`, `/d[/div/]`, `id('[')/r[]`, `/d[foo /// *]`, `/d[foo / / *]`, `/d[foo///bar]`, `/d[///]`} {
		if !XPathInvalid(xpath) {
			t.Errorf("malformed XPath %q was accepted", xpath)
		}
	}
	if !XPathInvalid(`id('[')/r[`) {
		t.Fatal("malformed predicate after a quoted bracket was accepted")
	}
}

func TestMethodStringLiteralEdgeCases(t *testing.T) {
	if validHTMLStringColor("not-a-color") || !validHTMLStringColor("red") || validHTMLStringColor("FFF") {
		t.Fatal("HTML color names did not follow the runtime name table")
	}
	if StringTemplateInvalid(`\@`) == false || !StringTemplateInvalid(`\@1?yes@`) || StringTemplateInvalid(`\@1?yes#no\@`) || StringTemplateInvalid(`\@1?hello@world#right\@`) || StringTemplateInvalid(`\q`) {
		t.Fatal("STRFORM conditional escape validation is incorrect")
	}
	for _, template := range []string{`\@1?yes\@`, `\@1?hello "#world\@`, `\@1?hello (#world\@`, `\@1?hello [#world\@`, `\@1?left#right # tail\@`} {
		if StringTemplateInvalid(template) || StringTemplateConstant(template) {
			t.Fatalf("native-valid conditional STRFORM %q was rejected or treated as constant", template)
		}
	}
	for _, template := range []string{"plain\n{", "plain\n%", `plain\{literal\}`} {
		if StringTemplateInvalid(template) || !StringTemplateConstant(template) {
			t.Fatalf("native constant STRFORM %q was rejected or treated as dynamic", template)
		}
	}
	for _, source := range []string{"<img src='missing'>", "<BR></BR>"} {
		if !HTMLPureMarkup(source) {
			t.Fatalf("markup %q should be accepted as pure markup", source)
		}
	}
	for _, source := range []string{"<IMG\tsrc='missing'>", "<BR>"} {
		if !HTMLStringLinesStalls(source) {
			t.Fatalf("nonprogressing markup %q was accepted", source)
		}
	}
}

func TestNumericFormatLegacyPrecisionFallback(t *testing.T) {
	for _, test := range []struct {
		format, engine string
		invalid        bool
	}{
		{"Q100", "emuera-1824", false},
		{"Q100", "common", false},
		{"Q100", "emuera-em", true},
		{"Q001", "common", true},
		{"B100", "emuera-1824", false},
		{"R100", "emuera-1824", false},
		{"B2", "emuera-1824", true},
		{"D1000000000", "emuera-1824", false},
		{"D1000000000", "emuera-em", true},
	} {
		if got := NumericFormatInvalid(test.format, test.engine); got != test.invalid {
			t.Errorf("%s/%s invalid=%v", test.engine, test.format, got)
		}
	}
}
