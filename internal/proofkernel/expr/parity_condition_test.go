package expr

import (
	"testing"
)

func TestVerifyConditionRejectsUnstableSubject(t *testing.T) {
	certificate := ExprCertificate{Nodes: []ExprNode{
		{},
		{Kind: ExprArray, Symbol: "RAND", First: 0, Count: 0},
		{Kind: ExprInteger, Value: Constant(0), Provenance: LiteralProvenance},
		{Kind: ExprBinary, Symbol: "<", Left: 1, Right: 2},
		{Kind: ExprBinary, Symbol: ">=", Left: 1, Right: 2},
		{Kind: ExprBinary, Symbol: "&&", Left: 3, Right: 4},
	}, Root: 5}
	if _, ok := VerifyCondition(certificate); ok {
		t.Fatal("unstable RAND condition was certified")
	}
}

func TestVerifyConditionRejectsMutatingComparisons(t *testing.T) {
	for _, op := range []string{"++", "--", "++post", "--post"} {
		certificate := ExprCertificate{Nodes: []ExprNode{
			{},
			{Kind: ExprFact, Symbol: "X", Provenance: MutableFactProvenance},
			{Kind: ExprInteger, Value: Constant(0), Provenance: LiteralProvenance},
			{Kind: ExprUnary, Symbol: op, Left: 1},
			{Kind: ExprBinary, Symbol: ">=", Left: 3, Right: 2},
			{Kind: ExprBinary, Symbol: "<", Left: 3, Right: 2},
			{Kind: ExprBinary, Symbol: "||", Left: 4, Right: 5},
			{Kind: ExprBinary, Symbol: ">=", Left: 1, Right: 2},
			{Kind: ExprBinary, Symbol: "&&", Left: 3, Right: 2},
			{Kind: ExprBinary, Symbol: "||", Left: 7, Right: 8},
			{Kind: ExprBinary, Symbol: "<", Left: 1, Right: 2},
			{Kind: ExprBinary, Symbol: "||", Left: 9, Right: 10},
		}}
		for _, root := range []uint32{6, 11} {
			certificate.Root = root
			if value, ok := VerifyCondition(certificate); ok {
				t.Fatalf("%s root %d certified as %d", op, root, value)
			}
		}
		certificate.Nodes = append(certificate.Nodes, ExprNode{Kind: ExprBinary, Symbol: "&&", Left: 2, Right: 3})
		certificate.Root = uint32(len(certificate.Nodes) - 1)
		if value, ok := VerifyCondition(certificate); !ok || value != 0 {
			t.Fatalf("skipped %s = %d/%v, want 0/true", op, value, ok)
		}
	}
}

func TestVerifyConditionNormalizesPureBooleanForms(t *testing.T) {
	newCertificate := func(nodes []ExprNode, root uint32) ExprCertificate {
		return ExprCertificate{Nodes: append([]ExprNode{{}}, nodes...), Root: root}
	}
	for _, test := range []struct {
		name        string
		certificate ExprCertificate
		want        int
	}{
		{
			name: "inverted comparison contradiction",
			certificate: newCertificate([]ExprNode{
				{Kind: ExprFact, Symbol: "X", Value: Interval(-10, 10), Provenance: MutableFactProvenance},
				{Kind: ExprInteger, Value: Constant(0), Provenance: LiteralProvenance},
				{Kind: ExprBinary, Symbol: "!=", Left: 1, Right: 2},
				{Kind: ExprUnary, Symbol: "!", Left: 3},
				{Kind: ExprBinary, Symbol: ">", Left: 1, Right: 2},
				{Kind: ExprBinary, Symbol: "&&", Left: 4, Right: 5},
			}, 6),
			want: 0,
		},
		{
			name: "de morgan contradiction",
			certificate: newCertificate([]ExprNode{
				{Kind: ExprFact, Symbol: "X", Value: Interval(-10, 10), Provenance: MutableFactProvenance},
				{Kind: ExprInteger, Value: Constant(0), Provenance: LiteralProvenance},
				{Kind: ExprBinary, Symbol: "<", Left: 1, Right: 2},
				{Kind: ExprBinary, Symbol: ">=", Left: 1, Right: 2},
				{Kind: ExprBinary, Symbol: "||", Left: 3, Right: 4},
				{Kind: ExprUnary, Symbol: "!", Left: 5},
			}, 6),
			want: 0,
		},
		{
			name: "double negated complement",
			certificate: newCertificate([]ExprNode{
				{Kind: ExprFact, Symbol: "X", Value: Interval(-10, 10), Provenance: MutableFactProvenance},
				{Kind: ExprInteger, Value: Constant(0), Provenance: LiteralProvenance},
				{Kind: ExprBinary, Symbol: "<", Left: 1, Right: 2},
				{Kind: ExprBinary, Symbol: ">=", Left: 1, Right: 2},
				{Kind: ExprBinary, Symbol: "||", Left: 3, Right: 4},
				{Kind: ExprUnary, Symbol: "!", Left: 5},
				{Kind: ExprUnary, Symbol: "!", Left: 6},
			}, 7),
			want: 1,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, ok := VerifyCondition(test.certificate)
			if !ok || got != test.want {
				t.Fatalf("VerifyCondition() = %d, %t; want %d, true", got, ok, test.want)
			}
		})
	}
}

func TestVerifyConditionNormalizationRejectsCallsAndUnknownInputs(t *testing.T) {
	for _, test := range []struct {
		name    string
		subject ExprNode
	}{
		{"call", ExprNode{Kind: ExprCall, Symbol: "F", Provenance: BuiltinProvenance}},
		{"array", ExprNode{Kind: ExprArray, Symbol: "A"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			certificate := ExprCertificate{Nodes: []ExprNode{
				{}, test.subject,
				{Kind: ExprInteger, Value: Constant(0), Provenance: LiteralProvenance},
				{Kind: ExprBinary, Symbol: "!=", Left: 1, Right: 2},
				{Kind: ExprUnary, Symbol: "!", Left: 3},
				{Kind: ExprBinary, Symbol: ">", Left: 1, Right: 2},
				{Kind: ExprBinary, Symbol: "&&", Left: 4, Right: 5},
			}, Root: 6}
			if _, ok := VerifyCondition(certificate); ok {
				t.Fatal("unexpectedly certified")
			}
		})
	}
}

func TestCertificateExpressionStructuralEquality(t *testing.T) {
	certificate := ExprCertificate{
		Nodes: []ExprNode{
			{},
			{Kind: ExprFact, Symbol: "A", Value: Interval(0, 9), Provenance: MutableFactProvenance},
			{Kind: ExprFact, Symbol: "a", Value: Interval(0, 9), Provenance: MutableFactProvenance},
			{Kind: ExprUnary, Symbol: "-", Left: 1},
			{Kind: ExprUnary, Symbol: "-", Left: 2},
			{Kind: ExprBinary, Symbol: "+", Left: 3, Right: 1},
			{Kind: ExprBinary, Symbol: "+", Left: 4, Right: 2},
			{Kind: ExprConditional, Left: 1, Right: 5, Third: 3},
			{Kind: ExprConditional, Left: 2, Right: 6, Third: 4},
			{Kind: ExprCall, Symbol: "F", First: 0, Count: 2},
			{Kind: ExprCall, Symbol: "f", First: 2, Count: 2},
		},
		Args: []uint32{1, 5, 2, 6},
	}
	for _, pair := range [][2]uint32{{1, 2}, {3, 4}, {5, 6}, {7, 8}, {9, 10}} {
		if !sameCertificateExpression(certificate, pair[0], pair[1]) {
			t.Errorf("expressions %d and %d differ", pair[0], pair[1])
		}
	}
	for _, pair := range [][2]uint32{{0, 1}, {1, 99}, {1, 3}, {5, 7}, {9, 1}} {
		if sameCertificateExpression(certificate, pair[0], pair[1]) {
			t.Errorf("expressions %d and %d unexpectedly match", pair[0], pair[1])
		}
	}
	broken := certificate
	broken.Nodes = append([]ExprNode(nil), certificate.Nodes...)
	broken.Nodes[10].Count = 1
	if sameCertificateExpression(broken, 9, 10) {
		t.Fatal("calls with different arity matched")
	}
	broken.Nodes[10].Count, broken.Nodes[10].First = 2, 99
	if sameCertificateExpression(broken, 9, 10) {
		t.Fatal("call with invalid argument span matched")
	}
}

func TestCertificateExpressionStructuralEqualityRespectsNamePolicy(t *testing.T) {
	exact := NamePolicy{Variables: NameMatchExact, Functions: NameMatchExact, Labels: NameMatchExact, Configured: true}
	folded := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	for _, test := range []struct {
		name       string
		kind       ExprNodeKind
		foldedWant bool
	}{
		{name: "variable", kind: ExprFact, foldedWant: true},
		{name: "array", kind: ExprArray, foldedWant: true},
		{name: "function", kind: ExprCall, foldedWant: true},
		{name: "literal", kind: ExprString, foldedWant: false},
		{name: "operator", kind: ExprBinary, foldedWant: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			certificate := ExprCertificate{Nodes: []ExprNode{
				{},
				{Kind: test.kind, Symbol: "FOO"},
				{Kind: test.kind, Symbol: "foo"},
			}, NamePolicy: exact}
			if sameCertificateExpression(certificate, 1, 2) {
				t.Fatal("exact policy matched distinct spellings")
			}
			certificate.NamePolicy = folded
			if got := sameCertificateExpression(certificate, 1, 2); got != test.foldedWant {
				t.Fatalf("folded policy match = %t, want %t", got, test.foldedWant)
			}
		})
	}
}

func TestStableConditionSubjectShapes(t *testing.T) {
	certificate := ExprCertificate{
		Nodes: []ExprNode{
			{},
			{Kind: ExprFact, Value: Interval(0, 9), Provenance: MutableFactProvenance},
			{Kind: ExprInteger, Value: Constant(1), Provenance: LiteralProvenance},
			{Kind: ExprArray, Symbol: "A", First: 0, Count: 1},
			{Kind: ExprUnary, Symbol: "-", Left: 3},
			{Kind: ExprBinary, Symbol: "+", Left: 1, Right: 4},
			{Kind: ExprConditional, Left: 1, Right: 4, Third: 5},
		},
		Args: []uint32{2},
	}
	for _, id := range []uint32{1, 3, 4, 5, 6} {
		if !stableConditionSubject(certificate, id) {
			t.Errorf("subject %d was unstable", id)
		}
	}
	certificate.Nodes[3].Symbol = "RAND"
	if stableConditionSubject(certificate, 3) || stableConditionSubject(certificate, 0) || stableConditionSubject(certificate, 99) {
		t.Fatal("invalid or random subject was stable")
	}
}

func TestVerifyConditionContradictionsAndComplements(t *testing.T) {
	for _, test := range []struct {
		name, op string
		want     int
	}{{"contradiction", "&&", 0}, {"complement", "||", 1}} {
		t.Run(test.name, func(t *testing.T) {
			c := ExprCertificate{Nodes: []ExprNode{{}, {Kind: ExprFact, Value: Interval(-10, 10), Provenance: MutableFactProvenance}, {Kind: ExprInteger, Value: Constant(3), Provenance: LiteralProvenance}, {Kind: ExprBinary, Symbol: "<", Left: 1, Right: 2}, {Kind: ExprBinary, Symbol: ">=", Left: 1, Right: 2}, {Kind: ExprBinary, Symbol: test.op, Left: 3, Right: 4}}, Root: 5}
			got, ok := VerifyCondition(c)
			if !ok || got != test.want {
				t.Fatalf("VerifyCondition() = %d, %v", got, ok)
			}
		})
	}
}

func TestVerifyConditionExhaustsFiniteDomain(t *testing.T) {
	c := ExprCertificate{Nodes: []ExprNode{{}, {Kind: ExprFact, Value: Interval(0, 1), Provenance: MutableFactProvenance}, {Kind: ExprInteger, Value: Constant(0), Provenance: LiteralProvenance}, {Kind: ExprInteger, Value: Constant(1), Provenance: LiteralProvenance}, {Kind: ExprBinary, Symbol: ">=", Left: 1, Right: 2}, {Kind: ExprBinary, Symbol: "<=", Left: 1, Right: 3}, {Kind: ExprBinary, Symbol: "!=", Left: 1, Right: 2}, {Kind: ExprBinary, Symbol: "!=", Left: 1, Right: 3}, {Kind: ExprBinary, Symbol: "&&", Left: 4, Right: 5}, {Kind: ExprBinary, Symbol: "&&", Left: 8, Right: 6}, {Kind: ExprBinary, Symbol: "&&", Left: 9, Right: 7}}, Root: 10}
	if got, ok := VerifyCondition(c); !ok || got != 0 {
		t.Fatalf("VerifyCondition() = %d, %v", got, ok)
	}
}

func TestConditionOperatorNormalization(t *testing.T) {
	for source, want := range map[string]string{"<": ">=", "<=": ">", ">": "<=", ">=": "<", "==": "!=", "!=": "==", "<>": "==", "?": ""} {
		if got := invertedComparison(source); got != want {
			t.Errorf("invertedComparison(%q) = %q", source, got)
		}
	}
	for source, want := range map[string]string{"<": ">", "<=": ">=", ">": "<", ">=": "<=", "==": "=="} {
		if got := reverseConditionComparison(source); got != want {
			t.Errorf("reverseConditionComparison(%q) = %q", source, got)
		}
	}
}

func TestConditionHalfspaceBoundaries(t *testing.T) {
	for _, test := range []struct {
		operator          string
		bound             int
		empty, all, lower bool
	}{{">", maxInt(), true, false, true}, {"<", minInt(), true, false, false}, {">=", minInt(), false, true, true}, {"<=", maxInt(), false, true, false}, {"<", 4, false, false, false}, {">", 4, false, false, true}} {
		c := ExprCertificate{Nodes: []ExprNode{{}, {Kind: ExprFact, Value: Interval(minInt(), maxInt()), Provenance: MutableFactProvenance}, {Kind: ExprInteger, Value: Constant(test.bound), Provenance: LiteralProvenance}, {Kind: ExprBinary, Symbol: test.operator, Left: 1, Right: 2}}}
		_, half, ok := conditionHalf(c, 3)
		if !ok || half.empty != test.empty || half.all != test.all || half.lower != test.lower {
			t.Errorf("%s %d = %#v, %v", test.operator, test.bound, half, ok)
		}
	}
}

type conditionPolicyFacts map[string]Fact

func (f conditionPolicyFacts) Lookup(name string) (Fact, bool) {
	value, ok := f[name]
	return value, ok
}

func exactConditionNamePolicy() NamePolicy {
	return NamePolicy{Variables: NameMatchExact, Functions: NameMatchExact, Labels: NameMatchExact, Configured: true}
}

func exactConditionCertificate() ExprCertificate {
	return ExprCertificate{Nodes: []ExprNode{{}, {Kind: ExprFact, Symbol: "FOO", Value: Interval(-10, 10), Provenance: MutableFactProvenance, Present: true, Auth: "FOO"}, {Kind: ExprFact, Symbol: "foo", Value: Interval(-10, 10), Provenance: MutableFactProvenance, Present: true, Auth: "foo"}, {Kind: ExprInteger, Value: Constant(0), Provenance: LiteralProvenance}, {Kind: ExprBinary, Symbol: "<", Left: 1, Right: 3}, {Kind: ExprBinary, Symbol: ">=", Left: 2, Right: 3}, {Kind: ExprBinary, Symbol: "&&", Left: 4, Right: 5}}, Root: 6, Facts: conditionPolicyFacts{"FOO": {Value: Interval(-10, 10), Auth: "FOO"}, "foo": {Value: Interval(-10, 10), Auth: "foo"}}, NamePolicy: exactConditionNamePolicy()}
}

func TestVerifyConditionRespectsExactVariableNames(t *testing.T) {
	c := exactConditionCertificate()
	if got, ok := VerifyCondition(c); ok {
		t.Fatalf("exact distinct names certified contradiction: %d/%v", got, ok)
	}
	c.NamePolicy = NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	if got, ok := VerifyCondition(c); !ok || got != 0 {
		t.Fatalf("folded names not certified contradiction: %d/%v", got, ok)
	}
}
