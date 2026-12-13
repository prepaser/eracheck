package eval

import (
	"testing"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func evalTestExpression(source string, values flowvalue.Env) flowvalue.Value {
	operand := newOperandIR(source)
	if !operand.Parsed {
		return flowvalue.Unknown()
	}
	return EvalAbstractID(operand.Arena, operand.Expression, values)
}

func TestAbstractBuiltinsFollowEmueraConversionsAndRegex(t *testing.T) {
	emuera := flowvalue.Env{flowvalue.AbstractEmueraEMProfileFact: flowvalue.Constant(1)}
	cases := []struct {
		source string
		want   flowvalue.Value
	}{
		{`TOINT("")`, flowvalue.Constant(0)},
		{`TOINT(" 1")`, flowvalue.Constant(0)},
		{`TOINT("-12.9")`, flowvalue.Constant(-12)},
		{`TOINT("0x10")`, flowvalue.Constant(16)},
		{`STRCOUNT("banana", "an")`, flowvalue.Constant(2)},
		{`STRLENS("abc")`, flowvalue.Constant(3)},
		{`STRLENSU("abc")`, flowvalue.Constant(3)},
		{`CHARATU("abc", 1)`, flowvalue.StringConstant("b")},
		{`CHARATU("abc", 4294967296)`, flowvalue.StringConstant("")},
		{`CHARATU("abc", -1)`, flowvalue.StringConstant("")},
		{`STRFIND("banana", "na", 2)`, flowvalue.Constant(2)},
		{`STRFINDU("banana", "na", 3)`, flowvalue.Constant(4)},
		{`STRFIND("", "", 0)`, flowvalue.Constant(-1)},
		{`SUBSTRING("abc", -1, 2)`, flowvalue.StringConstant("ab")},
		{`SUBSTRINGU("abc", 1, 20)`, flowvalue.StringConstant("bc")},
		{`TOUPPER("aZ9")`, flowvalue.StringConstant("AZ9")},
		{`TOLOWER("Az9")`, flowvalue.StringConstant("az9")},
		{`CONVERT(255, 16)`, flowvalue.StringConstant("ff")},
		{`CONVERT(-1, 16)`, flowvalue.StringConstant("ffffffffffffffff")},
		{`CONVERT(-1, 10)`, flowvalue.StringConstant("-1")},
		{`UNICODE(65)`, flowvalue.StringConstant("A")},
		{`UNICODE(9)`, flowvalue.StringConstant("")},
		{`STRLENSU("😀é")`, flowvalue.Constant(3)},
		{`CHARATU("é", 0)`, flowvalue.StringConstant("é")},
		{`STRFINDU("a😀é", "é")`, flowvalue.Constant(3)},
		{`SUBSTRINGU("a😀é", 1, 2)`, flowvalue.StringConstant("😀")},
		{`ENCODETOUNI("é")`, flowvalue.Constant(0xe9)},
		{`ENCODETOUNI("😀", 0)`, flowvalue.Constant(0x1f600)},
		{`ENCODETOUNI("")`, flowvalue.Constant(-1)},
		{`ISNUMERIC("-12.9")`, flowvalue.Constant(1)},
		{`ISNUMERIC("12.")`, flowvalue.Constant(1)},
		{`ISNUMERIC("12x")`, flowvalue.Constant(0)},
		{`ISNUMERIC("x")`, flowvalue.Constant(0)},
		{`GROUPMATCH(1, 2, 1, 1)`, flowvalue.Constant(2)},
		{`GROUPMATCH("a", "b", "a")`, flowvalue.Constant(1)},
		{`NOSAMES(1, 2, 3)`, flowvalue.Constant(1)},
		{`NOSAMES(0, -1, 0)`, flowvalue.Constant(0)},
		{`NOSAMES("", "0", "1")`, flowvalue.Constant(1)},
		{`NOSAMES("a", "b", "a")`, flowvalue.Constant(0)},
		{`ALLSAMES(1, 1, 1)`, flowvalue.Constant(1)},
		{`ALLSAMES("a", "a", "b")`, flowvalue.Constant(0)},
		{`HTML_ESCAPE("\"<&>'")`, flowvalue.StringConstant("&quot;&lt;&amp;&gt;&apos;")},
		{`HTML_TOPLAINTEXT("plain 한글")`, flowvalue.StringConstant("plain 한글")},
		{`HTML_STRINGLEN("")`, flowvalue.Constant(0)},
		{`HTML_STRINGLEN("", 1)`, flowvalue.Constant(0)},
		{`HTML_STRINGLINES("", 10)`, flowvalue.Constant(0)},
		{`HTML_SUBSTRING("", 10)`, flowvalue.StringConstant("")},
		{`GETDISPLAYLINE(-1)`, flowvalue.Unknown()},
		{`GETDISPLAYLINE(0)`, flowvalue.Unknown()},
		{`UNICODEBYTE("A")`, flowvalue.Constant('A')},
		{`UNICODEBYTE("😀rest")`, flowvalue.Constant(0x1f600)},
		{`STRFORM("plain text")`, flowvalue.StringConstant("plain text")},
		{`ESCAPE("abc_123")`, flowvalue.StringConstant("abc_123")},
		{`FLOWINPUT(1, 1, 0, 0)`, flowvalue.Constant(0)},
		{`FLOWINPUTS(1, "default")`, flowvalue.Constant(0)},
		{`BITMAP_CACHE_ENABLE(1)`, flowvalue.Constant(0)},
		{`HOTKEY_STATE_INIT(4)`, flowvalue.Constant(0)},
		{`HOTKEY_STATE(1, 1)`, flowvalue.Constant(0)},
		{`GETKEY(-1)`, flowvalue.Constant(0)},
		{`GETKEYTRIGGERED(256)`, flowvalue.Constant(0)},
		{`GETKEY(0)`, flowvalue.Interval(0, 1)},
		{`GCREATE(0, 1, 1)`, flowvalue.WithAbstractDependency(flowvalue.Interval(0, 1), flowvalue.AbstractRangeProof, "$STATE:GRAPHICS:0")},
		{`GCREATE(0, 1)`, flowvalue.Unknown()},
		{`GCLEAR(0, 0)`, flowvalue.Interval(0, 1)},
		{`GCLEAR(0, 0, 0, 0, 1, 1)`, flowvalue.Interval(0, 1)},
		{`SPRITECREATE("x", 0)`, flowvalue.Interval(0, 1)},
		{`CBGSETBUTTONSPRITE(1, "a", "b", 0, 0, 1)`, flowvalue.Interval(0, 1)},
		{`ISDEFINED("MISSING")`, flowvalue.Interval(0, 1)},
		{`EXISTFUNCTION("MISSING")`, flowvalue.Interval(0, 3)},
		{`EXISTMETH("MISSING")`, flowvalue.Interval(0, 3)},
		{`EXISTVAR("MISSING")`, flowvalue.Interval(0, 31)},
		{`MAP_EXIST("MISSING")`, flowvalue.WithAbstractDependency(flowvalue.Interval(0, 1), flowvalue.AbstractRangeProof, "$STATE:MAP:MISSING")},
		{`DT_FROMXML("x", "<x/>", "<x/>")`, flowvalue.WithAbstractDependency(flowvalue.Interval(0, 1), flowvalue.AbstractRangeProof, "$STATE:DT:x")},
		{`CBGCLEAR()`, flowvalue.Constant(1)},
		{`CBGCLEARBUTTON()`, flowvalue.Constant(1)},
		{`CBGREMOVEBMAP()`, flowvalue.Constant(1)},
		{`CBGREMOVERANGE(-1, 1)`, flowvalue.Constant(1)},
		{`CBGREMOVERANGE(X, Y)`, flowvalue.Constant(1)},
		{`ARRAYMSORT(K)`, flowvalue.Interval(0, 1)},
		{`OUTPUTLOG()`, flowvalue.Constant(1)},
		{`DT_RELEASE("missing")`, flowvalue.WithAbstractDependency(flowvalue.Constant(1), flowvalue.AbstractSymbolProof, "$STATE:DT:missing")},
		{`CURRENTALIGN() == "MIDDLE"`, flowvalue.Constant(0)},
		{`"MIDDLE" != CURRENTALIGN()`, flowvalue.Constant(1)},
		{`CURRENTALIGN() == "LEFT"`, flowvalue.Unknown()},
	}
	for _, tc := range cases {
		got := evalTestExpression(tc.source, emuera)
		if !flowvalue.SameProofValue(got, tc.want) {
			t.Errorf("%s = %#v, want %#v", tc.source, got, tc.want)
		}
	}
	overridden := flowvalue.CloneEnv(emuera)
	overridden[flowvalue.AbstractFunctionPrefix+"CURRENTALIGN"] = flowvalue.StringConstant("MIDDLE")
	if got := evalTestExpression(`CURRENTALIGN() == "MIDDLE"`, overridden); !got.IsConstant() || got.Min != 1 {
		t.Errorf("overridden CURRENTALIGN = %#v", got)
	}
	if got := evalTestExpression(`STRCOUNT("aaa", "a.")`, emuera); got.Tracked() {
		t.Fatalf("regex pattern must remain conservative: %#v", got)
	}
	for _, source := range []string{
		`STRLENS("가")`,
		`CHARATU("😀", 0)`,
		`SUBSTRING("é", 0, 1)`,
		`SUBSTRINGU("😀", 0, 1)`,
		`TOUPPER("é")`,
		`UNICODE(0xd800)`,
		`ISNUMERIC("0x10")`,
		`ISNUMERIC("1000000000000000000")`,
		`ISNUMERIC("１")`,
		`HTML_TOPLAINTEXT("<b>plain</b>")`,
		`HTML_TOPLAINTEXT("&amp;")`,
		`STRFORM("value={X}")`,
		`ESCAPE("a.b")`,
	} {
		if got := evalTestExpression(source, nil); got.Tracked() {
			t.Fatalf("%s must remain encoding-conservative: %#v", source, got)
		}
	}
	if got := evalTestExpression(`STRFINDU("a😀é", "é")`, nil); got.Tracked() {
		t.Fatalf("common STRFINDU must remain unknown")
	}
}
