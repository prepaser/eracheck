package engine

import (
	expr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"

	"strings"
	"testing"

	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func sameReferenceSummaryExpr(reference *sourceExpr, compact summaryExprRef) bool {
	return sameReferenceSummaryExprWithPolicy(reference, compact, defaultNamePolicy())
}

func sameReferenceSummaryExprWithPolicy(reference *sourceExpr, compact summaryExprRef, policy policy2.NamePolicy) bool {
	if reference == nil || !compact.valid() {
		return reference == nil && !compact.valid()
	}
	node := compact.node()
	wantSymbol := reference.symbol
	if reference.kind == sourceIdentifier || reference.kind == sourceArray {
		wantSymbol, _ = policy.Normalize(policy2.NameVariables, wantSymbol)
	} else if reference.kind == sourceCall {
		wantSymbol, _ = policy.Normalize(policy2.NameFunctions, wantSymbol)
	}
	if reference.kind != node.kind || wantSymbol != compact.symbol() || reference.value != node.value ||
		len(reference.args) != int(node.count) {
		return false
	}
	if !sameReferenceSummaryExprWithPolicy(reference.left, compact.child(node.left), policy) ||
		!sameReferenceSummaryExprWithPolicy(reference.right, compact.child(node.right), policy) ||
		!sameReferenceSummaryExprWithPolicy(reference.third, compact.child(node.third), policy) {
		return false
	}
	for i := range reference.args {
		if !sameReferenceSummaryExprWithPolicy(reference.args[i], compact.arg(i), policy) {
			return false
		}
	}
	return true
}

func referenceSummaryExprWithinLimits(root *sourceExpr) bool {
	type item struct {
		expression *sourceExpr
		depth      int
	}
	stack := []item{{root, 1}}
	for len(stack) > 0 {
		last := len(stack) - 1
		current := stack[last]
		stack = stack[:last]
		if current.expression == nil {
			continue
		}
		if current.depth > maxSummaryExpressionDepth || len(current.expression.args) > maxSummaryExpressionListCount {
			return false
		}
		next := current.depth + 1
		stack = append(stack,
			item{current.expression.left, next},
			item{current.expression.right, next},
			item{current.expression.third, next},
		)
		for _, argument := range current.expression.args {
			stack = append(stack, item{argument, next})
		}
	}
	return true
}

func TestSummaryExpressionParsesSystemVariableArray(t *testing.T) {
	arena := summaryExprArena{}
	expression, ok := parseSummaryExpressionIn(&arena, "TFLAG:X")
	if !ok || expression.node().kind != sourceArray || expression.symbol() != "TFLAG" {
		t.Fatalf("system variable expression = %#v, parsed=%t", expression.node(), ok)
	}
}

func TestSummaryExpressionArenaParity(t *testing.T) {
	tests := []string{
		"1 + 2 * 3", `"value"`, "ARG:1:2", "CALL(1, VALUE + 2)",
		"A ? B # C", "!(X != 0)", "-0x10", "++VALUE", "VALUE--", "ARRAY:(--INDEX)",
		"1 +", "FUNC(", "A::1", "!!0", "0+!!0", "!-0", "~!0", "!(!0)", "0+!0",
	}
	for _, source := range tests {
		reference, referenceOK := parseSourceExpression(source)
		arena := summaryExprArena{}
		compact, compactOK := parseSummaryExpressionIn(&arena, source)
		if referenceOK != compactOK || referenceOK && !sameReferenceSummaryExpr(reference, compact) {
			t.Fatalf("%q parity: reference=%v compact=%v", source, referenceOK, compactOK)
		}
	}
}

func TestSummaryExpressionRejectsDeepAndWideInput(t *testing.T) {
	deep := strings.Repeat("(", maxSummaryExpressionDepth+1) + "1" + strings.Repeat(")", maxSummaryExpressionDepth+1)
	if expression, ok := parseSummaryExpressionIn(&summaryExprArena{}, deep); ok || expression.valid() {
		t.Fatal("overly deep summary expression was accepted")
	}
	wide := "F(" + strings.Repeat("1,", maxSummaryExpressionListCount) + "1)"
	if expression, ok := parseSummaryExpressionIn(&summaryExprArena{}, wide); ok || expression.valid() {
		t.Fatal("overly wide summary expression was accepted")
	}
}

func TestSummaryExpressionCountsCallAndArrayChildrenForDepth(t *testing.T) {
	deep := strings.Repeat("1+", maxSummaryExpressionDepth-1) + "1"
	for _, source := range []string{"F(" + deep + ")", "A:" + deep} {
		if expression, ok := parseSummaryExpressionIn(&summaryExprArena{}, source); ok || expression.valid() {
			t.Fatalf("wrapped overly deep summary expression %q was accepted", source[:2])
		}
	}
}

func TestSourceExpressionKeepsLogicalOperatorsLeftAssociative(t *testing.T) {
	leftAssociative := expr.ExprCertificate{Nodes: []expr.ExprNode{
		{},
		{Kind: expr.ExprInteger, Value: Constant(1)},
		{Kind: expr.ExprInteger, Value: Constant(0)},
		{Kind: expr.ExprBinary, Symbol: "||", Left: 1, Right: 2},
		{Kind: expr.ExprInteger, Value: Constant(0)},
		{Kind: expr.ExprBinary, Symbol: "&&", Left: 3, Right: 4},
	}, Root: 5}
	if !VerifySourceExpression("1 || 0 && 0", leftAssociative) {
		t.Fatal("left-associative runtime shape was not accepted")
	}
	conventional := leftAssociative
	conventional.Nodes = append([]expr.ExprNode(nil), leftAssociative.Nodes...)
	conventional.Nodes[3] = expr.ExprNode{Kind: expr.ExprBinary, Symbol: "&&", Left: 2, Right: 4}
	conventional.Nodes[5] = expr.ExprNode{Kind: expr.ExprBinary, Symbol: "||", Left: 1, Right: 3}
	if VerifySourceExpression("1 || 0 && 0", conventional) {
		t.Fatal("conventional-precedence shape was accepted")
	}
}

func TestSourceExpressionCertificateShapes(t *testing.T) {
	tests := []struct {
		source      string
		certificate expr.ExprCertificate
	}{
		{"7", literalCertificate(7)},
		{`"text"`, stringCertificate("text")},
		{"Value", expr.ExprCertificate{Nodes: []expr.ExprNode{{}, {Kind: expr.ExprFact, Symbol: "VALUE"}}, Root: 1}},
		{"-Value", expr.ExprCertificate{Nodes: []expr.ExprNode{
			{}, {Kind: expr.ExprFact, Symbol: "VALUE"}, {Kind: expr.ExprUnary, Symbol: "-", Left: 1},
		}, Root: 2}},
		{"Value + 1", expr.ExprCertificate{Nodes: []expr.ExprNode{
			{}, {Kind: expr.ExprFact, Symbol: "VALUE"},
			{Kind: expr.ExprInteger, Value: Constant(1), Provenance: expr.LiteralProvenance},
			{Kind: expr.ExprBinary, Symbol: "+", Left: 1, Right: 2},
		}, Root: 3}},
		{"C ? 1 # 2", expr.ExprCertificate{Nodes: []expr.ExprNode{
			{}, {Kind: expr.ExprFact, Symbol: "C"},
			{Kind: expr.ExprInteger, Value: Constant(1), Provenance: expr.LiteralProvenance},
			{Kind: expr.ExprInteger, Value: Constant(2), Provenance: expr.LiteralProvenance},
			{Kind: expr.ExprConditional, Left: 1, Right: 2, Third: 3},
		}, Root: 4}},
		{"A:1", expr.ExprCertificate{Nodes: []expr.ExprNode{
			{}, {Kind: expr.ExprInteger, Value: Constant(1), Provenance: expr.LiteralProvenance},
			{Kind: expr.ExprArray, Symbol: "A", First: 0, Count: 1},
		}, Args: []uint32{1}, Root: 2}},
		{"F(1)", expr.ExprCertificate{Nodes: []expr.ExprNode{
			{}, {Kind: expr.ExprInteger, Value: Constant(1), Provenance: expr.LiteralProvenance},
			{Kind: expr.ExprCall, Symbol: "F", First: 0, Count: 1},
		}, Args: []uint32{1}, Root: 2}},
	}
	for _, test := range tests {
		if !VerifySourceExpression(test.source, test.certificate) {
			t.Errorf("%q did not match its certificate", test.source)
		}
		mutated := test.certificate
		mutated.Root = 0
		if VerifySourceExpression(test.source, mutated) {
			t.Errorf("%q matched an invalid root", test.source)
		}
	}
	call := tests[len(tests)-1].certificate
	call.Args = nil
	if VerifySourceExpression("F(1)", call) {
		t.Fatal("call matched an invalid argument span")
	}
	cycle := expr.ExprCertificate{Nodes: []expr.ExprNode{{}, {Kind: expr.ExprUnary, Symbol: "-", Left: 1}}, Root: 1}
	if VerifySourceExpression("-1", cycle) {
		t.Fatal("cyclic certificate was accepted")
	}
}

func TestSummaryExpressionArenaRewindsMalformedInput(t *testing.T) {
	var arena summaryExprArena
	if expression, ok := parseSummaryExpressionIn(&arena, "VALUE +"); ok || expression.valid() {
		t.Fatal("malformed expression was accepted")
	}
	expression, ok := parseSummaryExpressionIn(&arena, "VALUE")
	if !ok || expression.symbol() != "VALUE" {
		t.Fatalf("reused arena expression = %#v, %v", expression, ok)
	}
	arena.reset()
	expression, ok = parseSummaryExpressionIn(&arena, "OTHER + 2")
	if !ok || expression.symbol() != "+" || expression.child(expression.node().left).symbol() != "OTHER" || expression.child(expression.node().right).node().value != 2 {
		t.Fatalf("reset arena expression = %#v, %v", expression, ok)
	}
}

func TestAffineCounterRejectsUnknownNamePolicy(t *testing.T) {
	certificate := expr.ExprCertificate{
		NamePolicy: policy2.NamePolicy{Configured: true},
		Nodes:      []expr.ExprNode{{}, {Kind: expr.ExprFact, Symbol: "I"}}, Root: 1,
	}
	if _, ok := certificateAffineCounterOffset(certificate, "I"); ok {
		t.Fatal("unknown name policy authenticated a counter")
	}
}

func TestSourceExpressionConstantEvaluation(t *testing.T) {
	tests := []struct {
		source string
		want   value2.Value
		ok     bool
	}{
		{"1 + 2 * 3", Constant(7), true},
		{"-0x10", Constant(-16), true},
		{"1 ? 4 # 5", Constant(4), true},
		{"0 ? 4 # 5", Constant(5), true},
		{`"a" + "b"`, String("ab"), true},
		{"0 && UNKNOWN", Constant(0), true},
		{"1 || UNKNOWN", Constant(1), true},
		{"9007199254740993p1 - 18014398509481986", Constant(-2), true},
		{"9007199254740993p1 - 18014398509481984", Constant(0), true},
		{"FUNC(1)", Unknown(), false},
		{"ARRAY:1", Unknown(), false},
		{"1 +", Unknown(), false},
	}
	for _, test := range tests {
		got, ok := evalSourceConstantText(test.source)
		if test.want.Kind == value2.IntegerValue {
			if ok != test.ok || ok && got != test.want.Min {
				t.Errorf("evalSourceConstantText(%q) = %d, %v", test.source, got, ok)
			}
			continue
		}
		expression, _ := parseSourceExpression(test.source)
		value, valid := evalSourceConstant(expression)
		if valid != test.ok || valid && value != test.want {
			t.Errorf("evalSourceConstant(%q) = %#v, %v", test.source, value, valid)
		}
	}
}

func TestSourceExpressionParserShapes(t *testing.T) {
	for _, source := range []string{
		"ARRAY:1:2", "CALL(1, 2)", "!(A != 0)", "A & B | C", "++VALUE", "VALUE--", `"a\\\"b"`,
	} {
		if expression, ok := parseSourceExpression(source); !ok || expression == nil {
			t.Errorf("parseSourceExpression(%q) failed", source)
		}
	}
	for _, source := range []string{"A::1", "CALL(", "++1", "VALUE++--", "METHOD()++", `"unterminated`, "1 ? 2"} {
		if _, ok := parseSourceExpression(source); ok {
			t.Errorf("parseSourceExpression(%q) succeeded", source)
		}
	}
}

func TestSourceCaseHelpers(t *testing.T) {
	for _, test := range []struct {
		source   string
		selected int
		matched  bool
		known    bool
	}{
		{"1, 2, 3", 2, true, true},
		{"1 TO 3", 4, false, true},
		{"IS >= 2", 2, true, true},
		{"IS <> 2", 2, false, true},
		{"IS ? 2", 2, false, false},
		{"UNKNOWN", 2, false, false},
	} {
		matched, known := sourceCaseMatch(test.source, test.selected)
		if matched != test.matched || known != test.known {
			t.Errorf("sourceCaseMatch(%q, %d) = %v, %v", test.source, test.selected, matched, known)
		}
	}
	if !sourceCaseEmpty("3 TO 1, 5 TO 4") || sourceCaseEmpty("1 TO 3") || sourceCaseEmpty("1") {
		t.Fatal("sourceCaseEmpty classified ranges incorrectly")
	}
	for operator, want := range map[string]bool{
		"=": true, "==": true, "!=": false, "<>": false,
		"<": false, "<=": true, ">": false, ">=": true, "?": false,
	} {
		if got := compareSourceCase(2, 2, operator); got != want {
			t.Errorf("compareSourceCase(2, 2, %q) = %v", operator, got)
		}
	}
}

func TestSourceNumericAndStringForms(t *testing.T) {
	for source, want := range map[string]int{
		"1e2":                         100,
		"1e-1":                        0,
		"10000000000000000E0":         10000000000000000,
		"10000000000000000e1":         100000000000000000,
		"9007199254740993p1":          18014398509481984,
		"9007199254740993p0":          9007199254740993,
		"9007199254740993e4294967296": 9007199254740993,
		"0x2p3":                       16,
		"0xFFFFFFFFFFFFFFFF":          -1,
		"0xFFFFFFFFFFFFFFFFp1":        -2,
		"0x8000000000000000p0":        -9223372036854775808,
	} {
		if got, ok := evalSourceConstantText(source); !ok || got != want {
			t.Errorf("evalSourceConstantText(%q) = %d, %v", source, got, ok)
		}
	}
	for _, source := range []string{"9223372036854775807E1", "1e2147483647", "0x4000000000000000p1", "0xFFFFFFFFFFFFFFFFp-1"} {
		if _, ok := parseSourceInteger(source); ok {
			t.Fatalf("unsafe exponent literal %q was accepted", source)
		}
	}
	for source, want := range map[string]string{
		`"a\sb"`: "a b",
		`"a\Sb"`: "a　b",
		`"a\tb"`: "a\tb",
		`"a\nb"`: "a\nb",
	} {
		expression, ok := parseSourceExpression(source)
		if !ok || expression.symbol != want {
			t.Errorf("parseSourceExpression(%q) = %#v, %v", source, expression, ok)
		}
	}
}

func FuzzSummaryExpressionArenaParity(f *testing.F) {
	for _, source := range []string{"a", "A+B", "FUNC(A:1, 2)", "A ? B # C", `"x\\\"y"`, `@""`, "ARRAY:0++", "1++", "\x00", "0\x00", "!!0", "0+!!0", "!-0", "~!0", "!(!0)", "0+!0"} {
		f.Add(source)
	}
	f.Fuzz(func(t *testing.T, source string) {
		reference, referenceOK := parseSourceExpression(source)
		arena := summaryExprArena{}
		compact, compactOK := parseSummaryExpressionIn(&arena, source)
		if referenceOK && !referenceSummaryExprWithinLimits(reference) {
			if compactOK {
				t.Fatal("compact parser accepted an expression beyond its limits")
			}
			return
		}
		if referenceOK != compactOK || referenceOK && !sameReferenceSummaryExpr(reference, compact) {
			t.Fatalf("parity: reference=%v compact=%v", referenceOK, compactOK)
		}
	})
}
