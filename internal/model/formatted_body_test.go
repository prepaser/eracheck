package model

import "testing"

func TestFormattedBodyPreservesEscapedDelimiters(t *testing.T) {
	store := NewExprStore()
	id, ok := ParseExpression(&store, `@"\{1/0\}{1,5,LEFT}"`)
	if !ok {
		t.Fatal("formatted expression did not parse")
	}
	node, _ := store.Node(id)
	if got := store.Symbol(node.Symbol()); got != `{1/0}{1,5,LEFT}` {
		t.Fatalf("decoded value = %q", got)
	}
	if got := store.Symbol(node.FormattedSource()); got != `\{1/0\}{1,5,LEFT}` {
		t.Fatalf("source body = %q", got)
	}
	body := ParseFormattedBody(store.Symbol(node.FormattedSource()), NamePolicy{})
	if !body.Complete || body.Triple || len(body.Parts) != 1 || body.Parts[0] != (FormattedPart{Value: "1", Width: "5", Numeric: true}) {
		t.Fatalf("body = %#v", body)
	}
}

func TestStaticFormattedBodyRetainsRawEscapes(t *testing.T) {
	store := NewExprStore()
	id, ok := ParseExpression(&store, `@"\{1/0\}"`)
	if !ok {
		t.Fatal("formatted expression did not parse")
	}
	node, _ := store.Node(id)
	if node.FormattedDynamic() || store.Symbol(node.Symbol()) != `{1/0}` || store.Symbol(node.FormattedSource()) != `\{1/0\}` {
		t.Fatalf("decoded=%q raw=%q dynamic=%v", store.Symbol(node.Symbol()), store.Symbol(node.FormattedSource()), node.FormattedDynamic())
	}
}

func TestFormattedBodyTripleAndEscapes(t *testing.T) {
	for _, test := range []struct {
		source   string
		triple   bool
		complete bool
	}{
		{`***{1}`, true, true},
		{`\***{1}`, false, true},
		{`\\***{1}`, true, true},
		{`\@1?{1}#x\@`, false, false},
		{`{1,,LEFT}`, false, true},
		{`{1,5,}`, false, true},
	} {
		got := ParseFormattedBody(test.source, NamePolicy{})
		if got.Triple != test.triple || got.Complete != test.complete {
			t.Errorf("%q = %#v", test.source, got)
		}
	}
}

func TestFormattedBodyAlignmentPolicy(t *testing.T) {
	for _, tc := range []struct {
		name, alignment   string
		policy            NamePolicy
		complete, invalid bool
	}{
		{"fold", "left", NamePolicy{Variables: NameMatchFold, OrdinalIgnoreCase: true}, true, false},
		{"exact", "left", NamePolicy{Variables: NameMatchExact}, false, true},
		{"unknown", "left", NamePolicy{}, false, false},
		{"bad", "BAD", NamePolicy{Variables: NameMatchExact}, false, true},
		{"legacy-fold", "right", NamePolicy{Variables: NameMatchFold, CultureSensitive: true}, true, false},
		{"common-fold", "rIgHt", NamePolicy{Variables: NameMatchFold, CommonFold: true, CultureSensitive: true}, true, false},
		{"ordinal-distinct", "rİght", NamePolicy{Variables: NameMatchFold, OrdinalIgnoreCase: true}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := ParseFormattedBody("{0,1,"+tc.alignment+"}", tc.policy)
			if body.Complete != tc.complete || body.Invalid != tc.invalid {
				t.Fatalf("body = %#v", body)
			}
		})
	}
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		policy := NamePolicyForRuntime(RuntimeSettings{Loaded: true, Engine: engine, IgnoreCase: TriEnabled})
		for _, alignment := range []string{"RIGHT", "right", "rIgHt"} {
			if body := ParseFormattedBody("{0,1,"+alignment+"}", policy); !body.Complete || body.Invalid {
				t.Errorf("%s/%s: %#v", engine, alignment, body)
			}
		}
	}
}

func TestNativeIntegerLiteralAdmissionWithoutExactValue(t *testing.T) {
	for _, source := range []string{"4611686018427387903p1", "0x4000000000000000p1"} {
		if !ValidNativeIntegerLiteral(source) {
			t.Errorf("native token %q rejected", source)
		}
		if _, exact := ParseIntLiteral(source); exact {
			t.Errorf("platform-dependent token %q received an exact value", source)
		}
	}
	if ValidNativeIntegerLiteral("4611686018427388928p1") {
		t.Fatal("overflow accepted")
	}
}

func TestFormattedStringSymbolRemapping(t *testing.T) {
	node := ExprNode{Kind: ExprString, Data: exprFormattedMask | exprFormattedDynamicMask | 7 | 9<<32}
	remapped, ok := node.WithStringSymbols(11, SymbolID(exprFormattedSourceMask))
	if !ok || remapped.Symbol() != 11 || remapped.FormattedSource() != SymbolID(exprFormattedSourceMask) || !remapped.Formatted() || !remapped.FormattedDynamic() {
		t.Fatalf("remapped node = %#v, ok = %v", remapped, ok)
	}
	if _, ok := node.WithStringSymbols(11, SymbolID(exprFormattedSourceMask+1)); ok {
		t.Fatal("accepted overflowing raw symbol")
	}
	if _, ok := (ExprNode{Kind: ExprString}).WithStringSymbols(11, 1); ok {
		t.Fatal("accepted raw symbol for a plain string")
	}
	if _, ok := (ExprNode{Kind: ExprInteger}).WithStringSymbols(11, 0); ok {
		t.Fatal("accepted non-string node")
	}
}
