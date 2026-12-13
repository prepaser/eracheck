package expr

import "testing"

func TestEarlierBuiltinConstructionBeforeZeroDivision(t *testing.T) {
	for _, test := range []struct {
		name, call string
		make       func(*legacyLoadReductionBuilder) uint32
		want       bool
	}{
		{"invalid regex quantifier", `STRCOUNT("x","{00}")`, func(b *legacyLoadReductionBuilder) uint32 { return b.call("STRCOUNT", b.string("x"), b.string("{00}")) }, false},
		{"invalid regex class", `STRCOUNT("x","[B-[]")`, func(b *legacyLoadReductionBuilder) uint32 {
			return b.call("STRCOUNT", b.string("x"), b.string("[B-[]"))
		}, false},
		{"valid regex", `STRCOUNT("x","[a-z]")`, func(b *legacyLoadReductionBuilder) uint32 {
			return b.call("STRCOUNT", b.string("x"), b.string("[a-z]"))
		}, true},
		{"invalid color", `COLOR_FROMRGB(256,0,0)`, func(b *legacyLoadReductionBuilder) uint32 {
			return b.call("COLOR_FROMRGB", b.integer(256), b.integer(0), b.integer(0))
		}, false},
		{"valid color", `COLOR_FROMRGB(255,0,0)`, func(b *legacyLoadReductionBuilder) uint32 {
			return b.call("COLOR_FROMRGB", b.integer(255), b.integer(0), b.integer(0))
		}, true},
		{"transparent", `COLOR_FROMNAME("Transparent")`, func(b *legacyLoadReductionBuilder) uint32 { return b.call("COLOR_FROMNAME", b.string("Transparent")) }, false},
		{"valid color name", `COLOR_FROMNAME("Red")`, func(b *legacyLoadReductionBuilder) uint32 { return b.call("COLOR_FROMNAME", b.string("Red")) }, true},
		{"ordinal color name", `COLOR_FROMNAME("Tranſparent")`, func(b *legacyLoadReductionBuilder) uint32 { return b.call("COLOR_FROMNAME", b.string("Tranſparent")) }, true},
		{"invalid index", `ENCODETOUNI("a",1)`, func(b *legacyLoadReductionBuilder) uint32 { return b.call("ENCODETOUNI", b.string("a"), b.integer(1)) }, false},
		{"valid index", `ENCODETOUNI("a",0)`, func(b *legacyLoadReductionBuilder) uint32 { return b.call("ENCODETOUNI", b.string("a"), b.integer(0)) }, true},
		{"invalid config", `GETCONFIG("")`, func(b *legacyLoadReductionBuilder) uint32 { return b.call("GETCONFIG", b.string("")) }, false},
		{"invalid line", `STRLENS(GETLINESTR(""))`, func(b *legacyLoadReductionBuilder) uint32 {
			return b.call("STRLENS", b.call("GETLINESTR", b.string("")))
		}, false},
		{"string length", `STRLENS("x")`, func(b *legacyLoadReductionBuilder) uint32 { return b.call("STRLENS", b.string("x")) }, true},
		{"negative string repeat", `STRLENS("x"*-1)`, func(b *legacyLoadReductionBuilder) uint32 {
			one := b.integer(1)
			b.nodes = append(b.nodes, ExprNode{Kind: ExprUnary, Symbol: "-", Left: one})
			negative := uint32(len(b.nodes) - 1)
			return b.call("STRLENS", b.binary("*", b.string("x"), negative))
		}, false},
		{"large string repeat", `STRLENS("x"*10000)`, func(b *legacyLoadReductionBuilder) uint32 {
			return b.call("STRLENS", b.binary("*", b.string("x"), b.integer(10000)))
		}, false},
		{"valid string repeat", `STRLENS("x"*1)`, func(b *legacyLoadReductionBuilder) uint32 {
			return b.call("STRLENS", b.binary("*", b.string("x"), b.integer(1)))
		}, true},
		{"random", `RAND(2)`, func(b *legacyLoadReductionBuilder) uint32 { return b.call("RAND", b.integer(2)) }, true},
		{"sign", `SIGN(1)`, func(b *legacyLoadReductionBuilder) uint32 { return b.call("SIGN", b.integer(1)) }, true},
		{"maximum", `MAX(1,2)`, func(b *legacyLoadReductionBuilder) uint32 { return b.call("MAX", b.integer(1), b.integer(2)) }, true},
		{"minimum", `MIN(1,2)`, func(b *legacyLoadReductionBuilder) uint32 { return b.call("MIN", b.integer(1), b.integer(2)) }, true},
		{"limit", `LIMIT(1,0,2)`, func(b *legacyLoadReductionBuilder) uint32 {
			return b.call("LIMIT", b.integer(1), b.integer(0), b.integer(2))
		}, true},
		{"integer parse", `TOINT("1")`, func(b *legacyLoadReductionBuilder) uint32 { return b.call("TOINT", b.string("1")) }, true},
		{"numeric parse", `ISNUMERIC("1")`, func(b *legacyLoadReductionBuilder) uint32 { return b.call("ISNUMERIC", b.string("1")) }, true},
		{"string find", `STRFIND("abc","a")`, func(b *legacyLoadReductionBuilder) uint32 { return b.call("STRFIND", b.string("abc"), b.string("a")) }, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			b := newLegacyLoadReductionBuilder()
			call := test.make(b)
			condition, alternative := b.integer(0), b.integer(0)
			b.nodes = append(b.nodes, ExprNode{Kind: ExprConditional, Left: condition, Right: call, Third: alternative})
			branch := uint32(len(b.nodes) - 1)
			zero := b.binary("/", b.integer(1), b.integer(0))
			root := b.binary("+", branch, zero)
			certificate := b.certificate(root)
			certificate.Source = `(0?` + test.call + `#0)+1/0`
			if !VerifySourceExpression(certificate.Source, certificate) {
				t.Fatal("source did not match certificate")
			}
			if got := HasZeroDivision(certificate); got != test.want {
				t.Fatalf("runtime zero = %v, want %v", got, test.want)
			}
			if got := HasLiteralZeroDivision(certificate); got != test.want {
				t.Fatalf("load-time zero = %v, want %v", got, test.want)
			}
			certificate.Root = b.binary("+", zero, branch)
			certificate.Nodes = b.nodes
			certificate.Source = `1/0+(0?` + test.call + `#0)`
			if runtime, load := HasZeroDivision(certificate), HasLiteralZeroDivision(certificate); !runtime || !load {
				t.Fatalf("earlier zero division was lost: runtime=%v load=%v construction=%v", runtime, load, literalZeroDivisionConstructionValid(certificate, certificate.Root, make([]bool, len(certificate.Nodes))))
			}
		})
	}
}

func TestNativeRegexConstructionSubset(t *testing.T) {
	for _, test := range []struct {
		pattern string
		want    bool
	}{
		{`\_`, false}, {`{00}`, false}, {`[B-[]`, false}, {`[a-z]+`, true}, {`(?=x)`, true}, {`\?`, true},
	} {
		if got := literalReductionRegexSafe(test.pattern); got != test.want {
			t.Errorf("pattern %q: got %v, want %v", test.pattern, got, test.want)
		}
	}
}
