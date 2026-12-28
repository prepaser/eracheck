package model

import (
	"strings"
	"testing"
)

func TestParseExpressionBuildsCompactTree(t *testing.T) {
	store := NewExprStore()
	id, ok := ParseExpression(&store, `VALUE:1 + METHOD("x")`)
	if !ok {
		t.Fatal("expression was not parsed")
	}
	node, _ := store.Node(id)
	if node.Kind != ExprBinary || store.Symbol(node.Symbol()) != "+" {
		t.Fatalf("root = %#v", node)
	}
	left, _ := store.Node(node.Left)
	right, _ := store.Node(node.Right)
	if left.Kind != ExprArray || right.Kind != ExprCall || store.Symbol(left.Symbol()) != "VALUE" || store.Symbol(right.Symbol()) != "METHOD" {
		t.Fatalf("children = %#v, %#v", left, right)
	}
}

func TestParseExpressionKeepsLogicalOperatorsLeftAssociative(t *testing.T) {
	store := NewExprStore()
	id, ok := ParseExpression(&store, "1 || 0 && 0")
	if !ok {
		t.Fatal("mixed logical expression was not parsed")
	}
	root, _ := store.Node(id)
	if root.Kind != ExprBinary || store.Symbol(root.Symbol()) != "&&" {
		t.Fatalf("root = %#v", root)
	}
	left, _ := store.Node(root.Left)
	if left.Kind != ExprBinary || store.Symbol(left.Symbol()) != "||" {
		t.Fatalf("left = %#v", left)
	}
}

func TestParseExpressionRollsBackMalformedInput(t *testing.T) {
	store := NewExprStore()
	beforeNodes, beforeArgs, beforeSymbols := store.NodeCount(), store.ArgCount(), store.SymbolCount()
	if _, ok := ParseExpression(&store, "VALUE +"); ok {
		t.Fatal("malformed expression was accepted")
	}
	if store.NodeCount() != beforeNodes || store.ArgCount() != beforeArgs || store.SymbolCount() != beforeSymbols {
		t.Fatalf("store changed after failed parse: %d/%d/%d", store.NodeCount(), store.ArgCount(), store.SymbolCount())
	}
}

func TestParseExpressionBoundsDepthAndRollsBack(t *testing.T) {
	store := NewExprStore()
	beforeNodes, beforeArgs, beforeSymbols := store.NodeCount(), store.ArgCount(), store.SymbolCount()
	source := strings.Repeat("(", 500_000) + "1" + strings.Repeat(")", 500_000)
	if id, ok := ParseExpression(&store, source); ok || id != 0 {
		t.Fatal("deeply nested expression was accepted")
	}
	if store.NodeCount() != beforeNodes || store.ArgCount() != beforeArgs || store.SymbolCount() != beforeSymbols {
		t.Fatalf("store changed after depth limit: %d/%d/%d", store.NodeCount(), store.ArgCount(), store.SymbolCount())
	}

	source = strings.Repeat("1 + ", maxExpressionDepth) + "1"
	if id, ok := ParseExpression(&store, source); ok || id != 0 {
		t.Fatal("deep left-associative expression was accepted")
	}
}

func TestParseExpressionBoundsArgumentCount(t *testing.T) {
	for _, count := range []int{maxExpressionListCount, maxExpressionListCount + 1} {
		source := "CALL(" + strings.Repeat("0,", count-1) + "0)"
		store := NewExprStore()
		beforeNodes, beforeArgs, beforeSymbols := store.NodeCount(), store.ArgCount(), store.SymbolCount()
		id, ok := ParseExpression(&store, source)
		if count == maxExpressionListCount {
			if !ok {
				t.Fatal("65535-argument call was rejected")
			}
			node, nodeOK := store.Node(id)
			if !nodeOK || node.Kind != ExprCall || node.Count != uint16(count) || len(store.Args(node)) != count {
				t.Fatalf("call node = %#v, ok = %v", node, nodeOK)
			}
			continue
		}
		if ok || id != 0 {
			t.Fatal("65536-argument call was accepted")
		}
		if store.NodeCount() != beforeNodes || store.ArgCount() != beforeArgs || store.SymbolCount() != beforeSymbols {
			t.Fatalf("store changed after argument limit: %d/%d/%d", store.NodeCount(), store.ArgCount(), store.SymbolCount())
		}
	}
}

func TestParseExpressionCoversGrammarFamilies(t *testing.T) {
	tests := []struct {
		source string
		kind   ExprKind
	}{
		{"1 ? 2 # 3", ExprConditional},
		{"1 || 0 && 1 ^^ 0 !& 1 !| 0", ExprBinary},
		{"1 | 2 & 3 ^ 4", ExprBinary},
		{"1 == 1 != 0", ExprBinary},
		{"1 < 2 <= 2 > 1 >= 1", ExprBinary},
		{"1 << 2 >> 1", ExprBinary},
		{"1 + 2 - 3 * 4 / 2 % 2", ExprBinary},
		{"!(-(+ (~1)))", ExprUnary},
		{"++VALUE", ExprUnary},
		{"VALUE--", ExprUnary},
		{"ARRAY:0++", ExprUnary},
		{"ARRAY:(--INDEX)", ExprArray},
		{"EMPTY()", ExprCall},
		{"ARRAY:1:2", ExprArray},
		{`"a\\sb\\Sc\\td\\ne"`, ExprString},
		{"0x10p1", ExprInteger},
		{"0b10e10", ExprInteger},
	}
	for _, test := range tests {
		t.Run(test.source, func(t *testing.T) {
			store := NewExprStore()
			id, ok := ParseExpression(&store, test.source)
			if !ok {
				t.Fatal("expression was not parsed")
			}
			node, _ := store.Node(id)
			if node.Kind != test.kind {
				t.Fatalf("kind = %v, want %v", node.Kind, test.kind)
			}
		})
	}
}

func TestParseExpressionRejectsIncompleteForms(t *testing.T) {
	for _, source := range []string{"", "(", "1 ? 2", "CALL(1", "CALL(1 2)", "CALL(1,)", "F@G()", "ARRAY:", "*", "&&", "^^", "<>", "0 <> 0", "=", "?", "#", ":", "]", ",", `"open`} {
		store := NewExprStore()
		if _, ok := ParseExpression(&store, source); ok {
			t.Errorf("%q was accepted", source)
		}
	}
}

func TestParseExpressionRejectsOverflowingDecimalNames(t *testing.T) {
	for _, source := range []string{"9223372036854775808", "9223372036854775808 / 0"} {
		store := NewExprStore()
		if _, ok := ParseExpression(&store, source); ok {
			t.Fatalf("%q was accepted", source)
		}
	}
}

func TestParseExecutionExpressionKeepsOmittedArguments(t *testing.T) {
	strict := NewExprStore()
	if _, ok := ParseExpression(&strict, "CALL(1,,2)"); ok {
		t.Fatal("strict parser accepted omitted argument")
	}

	for _, test := range []struct {
		source  string
		present []bool
	}{
		{"CALL(1,,2,)", []bool{true, false, true}},
		{"CALL(1,)", []bool{true}},
	} {
		t.Run(test.source, func(t *testing.T) {
			store := NewExprStore()
			id, ok := ParseExecutionExpressionWithPolicy(&store, test.source, DefaultSyntaxPolicy())
			if !ok {
				t.Fatal("execution parser rejected omitted argument")
			}
			node, nodeOK := store.Node(id)
			args := store.Args(node)
			if !nodeOK || node.Kind != ExprCall || len(args) != len(test.present) {
				t.Fatalf("call node = %#v, args = %v", node, args)
			}
			for i, present := range test.present {
				if (args[i] != 0) != present {
					t.Fatalf("call args = %v, want presence %v", args, test.present)
				}
			}
		})
	}
}

func TestParseExpressionRejectsInvalidIncrementTargets(t *testing.T) {
	for _, source := range []string{"++1", "--METHOD()", "VALUE++--", "VALUE+++", "(VALUE + 1)++"} {
		store := NewExprStore()
		if _, ok := ParseExpression(&store, source); ok {
			t.Errorf("%q was accepted", source)
		}
	}
}

func TestParseExpressionRejectsControlCharactersInWords(t *testing.T) {
	for _, source := range []string{"\r0", "\f0", "VALUE\r0", "VALUE\f0"} {
		t.Run(source, func(t *testing.T) {
			store := NewExprStore()
			if _, ok := ParseExpression(&store, source); ok {
				t.Fatalf("%q was accepted", source)
			}
		})
	}
}

func TestParseExpressionRejectsRuntimeInvalidWords(t *testing.T) {
	for _, source := range []string{
		"A.B", "A'B", "A$B", "A[B]", "A{B}", `A\B`,
		"123abc", "1_0", "0b102", "0b1e2", "0b1p2", "0b", "0x", "1e+", "1p+", "0b-1", "0x-1",
	} {
		store := NewExprStore()
		if _, ok := ParseExpression(&store, source); ok {
			t.Errorf("%q was accepted", source)
		}
	}
}

func TestParseExpressionKeepsNativeSignedRadixLiterals(t *testing.T) {
	for source, want := range map[string]int{"0b+1": 1, "0x+1": 1} {
		store := NewExprStore()
		id, ok := ParseExpression(&store, source)
		if !ok {
			t.Fatalf("%q was rejected", source)
		}
		node, nodeOK := store.Node(id)
		if !nodeOK || node.Kind != ExprInteger || int(int64(node.Data)) != want {
			t.Fatalf("%q = %#v, want integer %d", source, node, want)
		}
	}
}

func TestParseExpressionKeepsPositiveBinaryExponentTokens(t *testing.T) {
	for source, want := range map[string]int{"0b1e+1": 10, "0b1p+1": 2} {
		store := NewExprStore()
		id, ok := ParseExpression(&store, source)
		if !ok {
			t.Errorf("%q was rejected", source)
			continue
		}
		node, nodeOK := store.Node(id)
		if !nodeOK || node.Kind != ExprInteger || node.Integer() != want {
			t.Errorf("%q = %#v, want integer %d", source, node, want)
		}
	}
}

func TestParseExpressionDoesNotCertifySignedNondecimalExponent(t *testing.T) {
	for _, source := range []string{"0b1e-1", "0b1p-1", "0x1p-1"} {
		store := NewExprStore()
		id, ok := ParseExpression(&store, source)
		if ok || id != 0 {
			t.Fatalf("%q was accepted as an expression", source)
		}
	}
}

func TestParseExpressionPreservesRuntimeExponentNames(t *testing.T) {
	store := NewExprStore()
	id, ok := ParseExpression(&store, "1p63")
	if !ok {
		t.Fatal("runtime exponent literal was rejected")
	}
	node, nodeOK := store.Node(id)
	if !nodeOK || node.Kind != ExprName || store.Symbol(node.Symbol()) != "1p63" {
		t.Fatalf("node = %#v, want runtime exponent name", node)
	}
}

func TestSelectorNameGrouping(t *testing.T) {
	for _, tc := range []struct {
		source  string
		grouped bool
	}{
		{"ITEMPRICE:KEY", false},
		{"ITEMPRICE:(KEY)", true},
		{"ITEMPRICE:((KEY))", true},
	} {
		store := NewExprStore()
		id, ok := ParseExpression(&store, tc.source)
		if !ok {
			t.Fatalf("cannot parse %q", tc.source)
		}
		array, _ := store.Node(id)
		args := store.Args(array)
		if len(args) != 1 {
			t.Fatalf("%q: %v", tc.source, args)
		}
		name, _ := store.Node(args[0])
		if name.Kind != ExprName || name.Grouped() != tc.grouped {
			t.Errorf("%q: %#v", tc.source, name)
		}
	}
}

func TestParseExpressionPreservesFormattedStringLiterals(t *testing.T) {
	for _, test := range []struct {
		source, left, right string
		dynamic             bool
	}{
		{`@"{ARG}" == "1"`, "{ARG}", "1", true},
		{`@"{STRLEN("text")}" == "4"`, `{STRLEN("text")}`, "4", true},
		{`@"text" == "text"`, "text", "text", false},
	} {
		store := NewExprStore()
		id, ok := ParseExpression(&store, test.source)
		if !ok {
			t.Fatalf("formatted string literal %q was rejected", test.source)
		}
		node, nodeOK := store.Node(id)
		if !nodeOK || node.Kind != ExprBinary {
			t.Fatalf("formatted string expression %q = %#v", test.source, node)
		}
		left, leftOK := store.Node(node.Left)
		if !leftOK || left.Kind != ExprString || !left.Formatted() || left.FormattedDynamic() != test.dynamic || store.Symbol(left.Symbol()) != test.left {
			t.Fatalf("formatted string operand %q = %#v", test.source, left)
		}
		right, rightOK := store.Node(node.Right)
		if !rightOK || right.Kind != ExprString || right.Formatted() || right.FormattedDynamic() || store.Symbol(right.Symbol()) != test.right {
			t.Fatalf("plain string operand %q = %#v", test.source, right)
		}
	}
}

func TestParseExpressionRejectsStrictFullWidthSpaceBoundary(t *testing.T) {
	policy := DefaultSyntaxPolicy()
	policy.AllowFullWidthSpace = false
	store := NewExprStore()
	if _, ok := ParseExpressionWithPolicy(&store, "A　B", policy); ok {
		t.Fatal("strict full-width-space boundary was accepted")
	}
}

func TestCompactLiteralHelpers(t *testing.T) {
	for source, want := range map[string]string{
		`a\sb`: "a b", `a\Sb`: "a　b", `a\tb`: "a\tb", `a\nb`: "a\nb", `a\\b`: "a\\b",
	} {
		if got := DecodeStringLiteral(source); got != want {
			t.Errorf("DecodeStringLiteral(%q) = %q, want %q", source, got, want)
		}
	}
	for _, source := range []string{"", "NAME", "1_0", "0x", "9223372036854775807e1", "0x4000000000000000p1", "0xFFFFFFFFFFFFFFFFp-1", "0x1p10000000000000000", "1e9223372036854775808", "999999999999999999999"} {
		if _, ok := ParseIntLiteral(source); ok {
			t.Errorf("ParseIntLiteral(%q) succeeded", source)
		}
	}
}

func TestParseIntLiteralNativeExponentSemantics(t *testing.T) {
	for source, want := range map[string]int{
		"1e-1":                        0,
		"10000000000000000e1":         100000000000000000,
		"9007199254740993p1":          18014398509481984,
		"9007199254740993p0":          9007199254740993,
		"9007199254740993e4294967296": 9007199254740993,
		"0xFFFFFFFFFFFFFFFF":          -1,
		"0xFFFFFFFFFFFFFFFFp1":        -2,
		"0x1p8000000000000000":        1,
		"0x1pFFFFFFFFFFFFFFFF":        0,
		"0x8000000000000000p0":        -9223372036854775808,
		"0b1111111111111111111111111111111111111111111111111111111111111111p1": -2,
	} {
		if got, ok := ParseIntLiteral(source); !ok || got != want {
			t.Errorf("ParseIntLiteral(%q) = %d, %v, want %d, true", source, got, ok, want)
		}
	}
}

func TestParseIntLiteralRejectsSignedNondecimalExponents(t *testing.T) {
	for _, source := range []string{"0b1e-1", "0b1p-1", "0x1p-1"} {
		if value, ok := ParseIntLiteral(source); ok {
			t.Errorf("ParseIntLiteral(%q) = %d, true; want rejected", source, value)
		}
	}
	for source, want := range map[string]int{"0b1e+1": 10, "0b1p+1": 2, "0x1p+1": 2, "1e-1": 0} {
		if value, ok := ParseIntLiteral(source); !ok || value != want {
			t.Errorf("ParseIntLiteral(%q) = %d, %v; want %d, true", source, value, ok, want)
		}
	}
}

func TestIsNativeInvalidNumericLiteral(t *testing.T) {
	for _, source := range []string{"0b1e-1", "0b1p-1", "0x1p-1", "0B1P-10", "0b1p-2", "0b2p-1"} {
		if !IsNativeInvalidNumericLiteral(source) {
			t.Errorf("IsNativeInvalidNumericLiteral(%q) = false", source)
		}
	}
	for _, source := range []string{"1e-1", "0b1e+1", "0b1p+1", "0x1p+1", "VALUE"} {
		if IsNativeInvalidNumericLiteral(source) {
			t.Errorf("IsNativeInvalidNumericLiteral(%q) = true", source)
		}
	}
}

func TestExpressionContainsNativeInvalidNumericLiteral(t *testing.T) {
	for _, source := range []string{"1 + 0b1p-1", "1 + 0b1p-2", "1 + 0b1p-", "ABS(0x1p-1)", "0 ? 1 # 0b1e-1", `@"{0b1p-1}"`, `@"%0x1p-1%"`, `@"\@1?{0b1p-1}#ok\@"`} {
		if !ExpressionContainsNativeInvalidNumericLiteral(source) {
			t.Errorf("ExpressionContainsNativeInvalidNumericLiteral(%q) = false", source)
		}
	}
	for _, source := range []string{"1 + 0b1p+1", "ABS(1e-1)", `"0b1p-1"`, `@"0b1p-1"`, `@"{0b1p+1}"`, `@"{STRLEN("0b1p-1")}"`} {
		if ExpressionContainsNativeInvalidNumericLiteral(source) {
			t.Errorf("ExpressionContainsNativeInvalidNumericLiteral(%q) = true", source)
		}
	}
}

func TestExpressionHasUnexpectedTrailingSource(t *testing.T) {
	for _, source := range []string{`1 trailing`, `"ok" trailing`, `CALL(1) trailing`, `1 (2)`, `X++ trailing`} {
		if !ExpressionHasUnexpectedTrailingSource(source) {
			t.Errorf("ExpressionHasUnexpectedTrailingSource(%q) = false", source)
		}
	}
	for _, source := range []string{`1 + trailing`, `"a b"`, `CALL (1)`, `A : 1`, `1 +`} {
		if ExpressionHasUnexpectedTrailingSource(source) {
			t.Errorf("ExpressionHasUnexpectedTrailingSource(%q) = true", source)
		}
	}
}

func TestConsecutiveUnaryOperators(t *testing.T) {
	for _, test := range []struct {
		source  string
		invalid bool
	}{
		{"-+VALUE", true}, {"! !VALUE", true}, {"~--VALUE", true}, {"1 / -+VALUE", true},
		{"-(+VALUE)", false}, {"1 + -VALUE", false}, {"VALUE++ + +VALUE", false}, {"ARRAY:(-(-1))", false},
	} {
		t.Run(test.source, func(t *testing.T) {
			store := NewExprStore()
			_, parsed := ParseExpression(&store, test.source)
			if parsed == test.invalid || HasAdjacentUnaryOperators(test.source, DefaultSyntaxPolicy()) != test.invalid {
				cursor := NewExpressionTokenCursor(test.source)
				var tokens []string
				for token, ok := cursor.Pop(); ok; token, ok = cursor.Pop() {
					tokens = append(tokens, token)
				}
				t.Fatalf("parsed=%v invalid=%v tokens=%q", parsed, test.invalid, tokens)
			}
		})
	}
}

func TestPrintValueExpressionPreservesRawString(t *testing.T) {
	for _, tc := range []struct{ source, want string }{
		{`"a"+'b\,c`, "b,c"},
		{`"a"+'b\n\"c`, "b\n\"c"},
		{`"a"+'`, ""},
	} {
		store := NewExprStore()
		id, ok := ParsePrintValueExpressionWithPolicy(&store, tc.source, DefaultSyntaxPolicy())
		if !ok {
			t.Fatalf("%q did not parse", tc.source)
		}
		root, _ := store.Node(id)
		right, _ := store.Node(root.Right)
		if root.Kind != ExprBinary || right.Kind != ExprString || store.Symbol(right.Symbol()) != tc.want {
			t.Fatalf("%q: root=%+v, right=%+v, value=%q", tc.source, root, right, store.Symbol(right.Symbol()))
		}
	}
}
