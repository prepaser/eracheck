package check

import (
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

func TestMethodStringChecksReportLiteralFailures(t *testing.T) {
	tests := []struct {
		name string
		ref  model.ExpressionReference
	}{
		{name: "tostr", ref: stringMethodRef("TOSTR", "1", `"Q"`)},
		{name: "moneystr", ref: stringMethodRef("MONEYSTR", "1", `"Q"`)},
		{name: "strform", ref: stringMethodRef("STRFORM", `"{"`)},
		{name: "html string length", ref: stringMethodRef("HTML_STRINGLEN", `"<"`)},
		{name: "html lines", ref: integerMethodRef("HTML_STRINGLINES", `"x"`, "0")},
		{name: "xml document", ref: stringMethodRef("XML_DOCUMENT", `"d"`, `"<"`)},
		{name: "xml xpath", ref: stringMethodRef("XML_SET", `"<d/>"`, `"/["`, `"x"`)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			analyzer := &Checker{validationPhase: contracts.ValidationParse}
			analyzer.methodStringChecks(test.ref, test.ref.Target)
			if len(analyzer.result.Candidates) != 1 || analyzer.result.Candidates[0].Code != "ERA178" {
				t.Fatalf("candidates = %#v", analyzer.result.Candidates)
			}
		})
	}

	analyzer := &Checker{validationPhase: contracts.ValidationParse, config: model.Config{Engine: "emuera-em"}}
	analyzer.methodStringChecks(stringMethodRef("TOSTR", "1", `"B2"`), "TOSTR")
	if len(analyzer.result.Candidates) != 0 {
		t.Fatalf("emuera-em binary format produced candidate: %#v", analyzer.result.Candidates)
	}
	analyzer = &Checker{validationPhase: contracts.ValidationParse, config: model.Config{Engine: "emuera-1824"}}
	analyzer.methodStringChecks(stringMethodRef("TOSTR", "1", `"B2"`), "TOSTR")
	if len(analyzer.result.Candidates) != 1 {
		t.Fatalf("emuera-1824 binary format candidates = %#v", analyzer.result.Candidates)
	}

	analyzer = &Checker{validationPhase: contracts.ValidationParse}
	analyzer.methodStringChecks(integerMethodRef("HTML_STRINGLINES", `""`, "0"), "HTML_STRINGLINES")
	if len(analyzer.result.Candidates) != 0 {
		t.Fatalf("empty HTML source produced candidate: %#v", analyzer.result.Candidates)
	}
	analyzer.methodStringChecks(integerMethodRef("HTML_STRINGLINES", "TEXT", "0"), "HTML_STRINGLINES")
	if len(analyzer.result.Candidates) != 0 {
		t.Fatalf("unknown HTML source produced candidate: %#v", analyzer.result.Candidates)
	}
	analyzer.methodStringChecks(integerMethodRef("HTML_STRINGLINES", `"x"`, "4294967296"), "HTML_STRINGLINES")
	if len(analyzer.result.Candidates) != 1 {
		t.Fatalf("wrapped zero HTML width candidates = %#v", analyzer.result.Candidates)
	}
	for _, source := range []string{`"<br>"`, `"<b></b>"`, `"<br><b></b>"`} {
		analyzer = &Checker{validationPhase: contracts.ValidationParse}
		analyzer.methodStringChecks(integerMethodRef("HTML_STRINGLINES", source, "0"), "HTML_STRINGLINES")
		if len(analyzer.result.Candidates) != 0 {
			t.Fatalf("pure HTML source %s produced candidate: %#v", source, analyzer.result.Candidates)
		}
	}
	for _, source := range []string{`"<b title="x"></b>"`, `"<b title='a&amp;b'></b>"`} {
		analyzer = &Checker{validationPhase: contracts.ValidationParse}
		analyzer.methodStringChecks(integerMethodRef("HTML_STRINGLINES", source, "0"), "HTML_STRINGLINES")
		if len(analyzer.result.Candidates) != 0 {
			t.Fatalf("quoted/entity HTML source %s produced candidate: %#v", source, analyzer.result.Candidates)
		}
	}
	analyzer = &Checker{validationPhase: contracts.ValidationParse}
	analyzer.methodStringChecks(integerMethodRef("HTML_STRINGLINES", `"<b title='a>b'></b>"`, "0"), "HTML_STRINGLINES")
	if len(analyzer.result.Candidates) != 1 {
		t.Fatalf("quote-contained greater-than was consumed as markup: %#v", analyzer.result.Candidates)
	}
	analyzer = &Checker{validationPhase: contracts.ValidationParse, loader: model.LoaderFacts{Runtime: model.RuntimeSettings{FontSize: 24, FontSizeKnown: true}}}
	analyzer.methodStringChecks(integerMethodRef("HTML_STRINGLINES", `"x"`, "-100000000"), "HTML_STRINGLINES")
	if len(analyzer.result.Candidates) != 0 {
		t.Fatalf("overflowed HTML width produced candidate: %#v", analyzer.result.Candidates)
	}
	analyzer = &Checker{validationPhase: contracts.ValidationParse, loader: model.LoaderFacts{Runtime: model.RuntimeSettings{FontSize: 24}}}
	analyzer.methodStringChecks(integerMethodRef("HTML_STRINGLINES", `"x"`, "-100000000"), "HTML_STRINGLINES")
	if len(analyzer.result.Candidates) != 0 {
		t.Fatalf("unknown HTML font size produced a candidate: %#v", analyzer.result.Candidates)
	}
	analyzer = &Checker{validationPhase: contracts.ValidationParse}
	analyzer.methodStringChecks(stringMethodRef("STRFORM", `"\n{"`), "STRFORM")
	if len(analyzer.result.Candidates) != 0 {
		t.Fatalf("STRFORM suffix after newline produced candidate: %#v", analyzer.result.Candidates)
	}
}

func TestHTMLStringLinesZeroWidthNewlines(t *testing.T) {
	for _, test := range []struct {
		source   string
		width    string
		fontSize int
		want     bool
	}{
		{`"\n"`, "0", 18, false},
		{`"&#10;"`, "0", 18, false},
		{`"<b>\n</b>"`, "0", 18, false},
		{`"\nx"`, "0", 18, true},
		{`"\n"`, "-1", 18, true},
		{`"&#10;"`, "-1", 1, true},
		{`"&#10;"`, "-1073741824", 24, false},
	} {
		analyzer := &Checker{validationPhase: contracts.ValidationParse, loader: model.LoaderFacts{Runtime: model.RuntimeSettings{FontSize: test.fontSize, FontSizeKnown: true}}}
		analyzer.methodStringChecks(integerMethodRef("HTML_STRINGLINES", test.source, test.width), "HTML_STRINGLINES")
		if got := len(analyzer.result.Candidates) != 0; got != test.want {
			t.Errorf("source %s width %s font %d: diagnostic = %v, want %v", test.source, test.width, test.fontSize, got, test.want)
		}
	}
}

func TestHTMLStringLinesStalledBreakTags(t *testing.T) {
	for _, test := range []struct {
		source string
		width  string
		want   bool
	}{
		{`"<BR>"`, "0", true},
		{`"<BR>"`, "2", true},
		{`"<br\t>"`, "2", true},
		{`"<b>"`, "2", true},
		{`"<br><BR>"`, "2", true},
		{`"<b><br>"`, "2", true},
		{`"<b><br></b>"`, "2", false},
		{`"<b></b><br>"`, "2", false},
		{`"&bogus;"`, "2", true},
		{`"&#65;"`, "2", false},
		{`"&#60;BR&#62;"`, "2", true},
		{`"<br >"`, "0", true},
		{`"<br >"`, "2", false},
		{`"<br>"`, "0", false},
		{`"<BR></BR>"`, "0", false},
	} {
		analyzer := &Checker{validationPhase: contracts.ValidationParse, loader: model.LoaderFacts{Runtime: model.RuntimeSettings{FontSize: 18, FontSizeKnown: true}}}
		analyzer.methodStringChecks(integerMethodRef("HTML_STRINGLINES", test.source, test.width), "HTML_STRINGLINES")
		if got := len(analyzer.result.Candidates) != 0; got != test.want {
			t.Errorf("source %s width %s: diagnostic = %v, want %v", test.source, test.width, got, test.want)
		}
	}
}

func TestMethodStringXMLRuntimeChecksCarryResourceGuards(t *testing.T) {
	analyzer := &Checker{validationPhase: contracts.ValidationExecute}
	analyzer.methodStringChecks(stringMethodRef("XML_DOCUMENT", `"d"`, `"<"`), "XML_DOCUMENT")
	if len(analyzer.result.RuntimeChecks) != 1 || analyzer.result.RuntimeChecks[0].PreconditionBuiltin != "XML_DOCUMENT" {
		t.Fatalf("XML_DOCUMENT runtime guard = %#v", analyzer.result.RuntimeChecks)
	}
	analyzer = &Checker{validationPhase: contracts.ValidationExecute}
	analyzer.methodStringChecks(stringMethodRef("XML_SET", `"<d/>"`, `"/["`, `"x"`), "XML_SET")
	if len(analyzer.result.RuntimeChecks) != 1 || analyzer.result.RuntimeChecks[0].PreconditionBuiltin != "XML_SET" {
		t.Fatalf("XML_SET runtime guard = %#v", analyzer.result.RuntimeChecks)
	}
}

func stringMethodRef(name string, values ...string) model.ExpressionReference {
	arguments := make([]model.Argument, len(values))
	for i, value := range values {
		arguments[i] = model.Argument{Source: value}
	}
	return model.ExpressionReference{Target: name, Arguments: arguments}
}

func integerMethodRef(name string, values ...string) model.ExpressionReference {
	ref := stringMethodRef(name, values...)
	for i, value := range values {
		if value == `"x"` {
			ref.Arguments[i].ValueKnown = true
			ref.Arguments[i].ValueString = true
			continue
		}
		var parsed int
		if value[0] == '-' {
			parsed = -1
		} else {
			parsed = 0
		}
		ref.Arguments[i].Integer = parsed
		ref.Arguments[i].IntegerKnown = true
	}
	return ref
}
