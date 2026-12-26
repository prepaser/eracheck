package syntax

import (
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestParsePreservesExpressionShape(t *testing.T) {
	arena := NewArena()
	expression, ok := ParseDefault(arena, "FOO:(1+2*3)")
	if !ok || !expression.Valid() {
		t.Fatalf("parse failed: %v", ok)
	}
	root := expression.Node()
	if root.Kind != Array || expression.Symbol() != "FOO" || root.Count != 1 {
		t.Fatalf("unexpected root: %#v %q", root, expression.Symbol())
	}
	index := expression.Arg(0)
	if index.Kind() != Binary || index.Symbol() != "+" || index.Child(index.Node().Right).Symbol() != "*" {
		t.Fatalf("unexpected index: %#v", index.Node())
	}
}

func TestParseRewindsInvalidInput(t *testing.T) {
	arena := NewArena()
	first, ok := ParseDefault(arena, "1")
	if !ok || first.ID() != 1 {
		t.Fatalf("first parse: %#v %v", first, ok)
	}
	mark := arena.Mark()
	if _, ok := ParseDefault(arena, "1+"); ok {
		t.Fatal("invalid expression accepted")
	}
	if arena.Mark() != mark {
		t.Fatalf("failed parse changed arena: got %#v want %#v", arena.Mark(), mark)
	}
	second, ok := ParseDefault(arena, "2")
	if !ok || second.ID() != ID(2) {
		t.Fatalf("arena was not rewound: %#v %v", second, ok)
	}
}

func TestArenaGrowthRetainsRefsAcrossRewindAndReset(t *testing.T) {
	arena := NewArena()
	first := arena.Ref(arena.Add(Node{Kind: Integer, Value: 42}))
	mark := arena.Mark()
	for i := range 130 {
		arena.Add(Node{Kind: Integer, Value: i})
	}
	if first.Node().Value != 42 || arena.PageCount() != 3 {
		t.Fatalf("growth lost the first node or pages: %#v, %d", first.Node(), arena.PageCount())
	}
	arena.Rewind(mark)
	if first.Node().Value != 42 || arena.Len() != 1 {
		t.Fatalf("rewind changed retained node: %#v, %d", first.Node(), arena.Len())
	}
	arena.Reset()
	for i := range 130 {
		id := arena.Add(Node{Kind: Integer, Value: i})
		if got := arena.Ref(id).Node().Value; got != i {
			t.Fatalf("node %d after reset: %d", i, got)
		}
	}
}

func TestParseDepthAndArgumentCaps(t *testing.T) {
	arena := NewArena()
	allowed := strings.Repeat("(", MaxExpressionDepth-1) + "1" + strings.Repeat(")", MaxExpressionDepth-1)
	if _, ok := ParseDefault(arena, allowed); !ok {
		t.Fatal("just-below-limit depth rejected")
	}
	deep := strings.Repeat("(", MaxExpressionDepth) + "1" + strings.Repeat(")", MaxExpressionDepth)
	if _, ok := ParseDefault(arena, deep); ok {
		t.Fatal("depth limit was not enforced")
	}
	args := make([]string, MaxExpressionListCount+1)
	for index := range args {
		args[index] = "1"
	}
	if _, ok := ParseDefault(arena, "F("+strings.Join(args[:MaxExpressionListCount], ",")+")"); !ok {
		t.Fatal("maximum argument count rejected")
	}
	if _, ok := ParseDefault(arena, "F("+strings.Join(args, ",")+")"); ok {
		t.Fatal("argument limit was not enforced")
	}
}

func TestParseUsesNameAndSyntaxPolicies(t *testing.T) {
	arena := NewArena()
	names := policy.DefaultNamePolicy()
	syntax := policy.DefaultSyntaxPolicy()
	expression, ok := Parse(arena, "foo(1)", names, syntax)
	if !ok || expression.Symbol() != "FOO" {
		t.Fatalf("folded call name: %#v %v", expression, ok)
	}
	expression, ok = Parse(arena, "foo(1)", policy.NamePolicy{Variables: policy.NameMatchExact, Functions: policy.NameMatchExact, Labels: policy.NameMatchExact, Configured: true}, syntax)
	if !ok || expression.Symbol() != "foo" {
		t.Fatalf("exact call name: %#v %v", expression, ok)
	}
	if _, ok := Parse(arena, "1　+2", names, policy.SyntaxPolicy{AllowFullWidthSpace: false, Configured: true}); ok {
		t.Fatal("disallowed full-width space accepted")
	}
}

func TestEvaluateConstantHonorsShortCircuitAndFaults(t *testing.T) {
	arena := NewArena()
	expression, ok := ParseDefault(arena, "0 && (ARG / 0)")
	if !ok {
		t.Fatal("parse failed")
	}
	result, state := EvaluateConstant(expression, nil, policy.DefaultNamePolicy())
	if state != ConstantKnown || !result.Constant() || result.Min != 0 {
		t.Fatalf("short circuit result: %#v %v", result, state)
	}
	expression, ok = ParseDefault(arena, "ARG / 0")
	if !ok {
		t.Fatal("fault parse failed")
	}
	_, state = EvaluateConstant(expression, nil, policy.DefaultNamePolicy())
	if state != ConstantFault {
		t.Fatalf("division fault state: %v", state)
	}
}

func TestLexicalHelpersRespectNesting(t *testing.T) {
	parts, ok := SplitTopLevel(`A(1, "x,y"),B`)
	if !ok || len(parts) != 2 || parts[0] != `A(1, "x,y")` || parts[1] != "B" {
		t.Fatalf("split: %#v %v", parts, ok)
	}
	if left, right, ok := SplitRange(`1 TO F(2, 3)`); !ok || left != "1" || right != "F(2, 3)" {
		t.Fatalf("range: %q %q %v", left, right, ok)
	}
	if got := FormName("MAIN (ARGS)", policy.DefaultSyntaxPolicy()); got != "MAIN" {
		t.Fatalf("form name: %q", got)
	}
}

func TestSplitSourceTopLevelPreservesMalformedTail(t *testing.T) {
	parts := SplitSourceTopLevel(`@"unterminated`, ',')
	if len(parts) != 1 || parts[0] != `@"unterminated` {
		t.Fatalf("parts: %#v", parts)
	}
}

func TestAssignmentPartsIgnoresNestedEquals(t *testing.T) {
	policy := policy.DefaultSyntaxPolicy()
	tests := []struct {
		source, left, right, operator string
	}{
		{`VALUE = F("a=b")`, "VALUE", `F("a=b")`, "="},
		{"VALUE += F(1)", "VALUE", "F(1)", "+="},
		{"VALUE++", "VALUE", "", "++"},
		{"--VALUE", "VALUE", "", "--"},
	}
	for _, test := range tests {
		left, right, operator, ok := AssignmentParts(test.source, policy)
		if !ok || left != test.left || right != test.right || operator != test.operator {
			t.Errorf("AssignmentParts(%q) = (%q, %q, %q, %t)", test.source, left, right, operator, ok)
		}
	}
	if _, _, _, ok := AssignmentParts(`VALUE == 1`, policy); ok {
		t.Fatal("comparison was accepted as assignment")
	}
	if _, _, _, ok := AssignmentParts(`XML_DOCUMENT(1, "<xml:r xmlns:xml='urn:wrong'/>")`, policy); ok {
		t.Fatal("embedded XML attribute was accepted as assignment")
	}
}

func TestStatementAssignmentPartsCompatibilityEqual(t *testing.T) {
	syntax := policy.DefaultSyntaxPolicy()
	for _, test := range []struct {
		source, left, right string
	}{
		{"VALUE == 1", "VALUE", "1"},
		{"VALUE:(ARG == 1) == 2", "VALUE:(ARG == 1)", "2"},
		{"LOCALS ===bonus(15)", "LOCALS", "=bonus(15)"},
	} {
		left, right, op, ok := StatementAssignmentParts(test.source, syntax)
		if !ok || left != test.left || right != test.right || op != "=" {
			t.Errorf("%q: got %q, %q, %q, %t", test.source, left, right, op, ok)
		}
	}
	if _, _, _, ok := StatementAssignmentParts("IF VALUE == 1", syntax); ok {
		t.Fatal("condition was accepted as an assignment")
	}
}

func TestParseRejectsAdjacentUnaryOperators(t *testing.T) {
	for _, test := range []struct {
		source string
		valid  bool
	}{
		{"-+VALUE", false}, {"! !VALUE", false}, {"~--VALUE", false}, {"1 / -+VALUE", false},
		{"-(+VALUE)", true}, {"1 + -VALUE", true}, {"VALUE++ + +VALUE", true}, {"ARRAY:(-(-1))", true},
	} {
		t.Run(test.source, func(t *testing.T) {
			_, ok := ParseDefault(NewArena(), test.source)
			if ok != test.valid {
				t.Fatalf("valid=%v want=%v", ok, test.valid)
			}
		})
	}
}

func TestParseExecutionPreservesOmittedArguments(t *testing.T) {
	for _, test := range []struct {
		source  string
		present []bool
		strict  bool
	}{
		{`XML_GET("<r/>","/r",,1/X)`, []bool{true, true, false, true}, false},
		{`F(,1,)`, []bool{false, true}, false}, {`F(,,)`, []bool{false, false}, false},
		{`F(1,)`, []bool{true}, false}, {`F()`, nil, true},
	} {
		t.Run(test.source, func(t *testing.T) {
			expression, ok := ParseExecution(NewArena(), test.source, policy.DefaultNamePolicy(), policy.DefaultSyntaxPolicy())
			if !ok || expression.Kind() != Call || int(expression.Node().Count) != len(test.present) {
				t.Fatalf("parse=%v node=%+v", ok, expression.Node())
			}
			for index, want := range test.present {
				if got := expression.Arg(index).Valid(); got != want {
					t.Fatalf("argument %d present=%v want=%v", index, got, want)
				}
			}
			if _, ok := ParseDefault(NewArena(), test.source); ok != test.strict {
				t.Fatalf("strict parse=%v want=%v", ok, test.strict)
			}
		})
	}
}

func TestParseExecutionOmittedArgumentCap(t *testing.T) {
	for _, test := range []struct {
		count int
		valid bool
	}{
		{MaxExpressionListCount, true}, {MaxExpressionListCount + 1, false},
	} {
		source := "F(" + strings.Repeat(",", test.count) + ")"
		if _, ok := ParseExecution(NewArena(), source, policy.DefaultNamePolicy(), policy.DefaultSyntaxPolicy()); ok != test.valid {
			t.Fatalf("omitted argument count %d: parsed=%v", test.count, ok)
		}
	}
}

func TestWholeCall(t *testing.T) {
	for _, tc := range []struct {
		source, name, args string
		ok                 bool
	}{
		{" FOO (1,(2)) ", "FOO", "1,(2)", true},
		{"Foo(\"a,b\")", "Foo", "\"a,b\"", true},
		{"GCREATE 0,10,(10)", "", "", false},
		{"F(1) + (2)", "", "", false},
		{"F(1", "", "", false},
		{"F([1))", "", "", false},
		{"2F(1)", "", "", false},
		{"変数(1)", "変数", "1", true},
		{"first.second(1)", "", "", false},
		{"1/(1)", "", "", false},
		{"F()", "F", "", true},
	} {
		name, args, ok := WholeCall(tc.source, policy.DefaultSyntaxPolicy())
		if name != tc.name || args != tc.args || ok != tc.ok {
			t.Errorf("%q: got %q %q %t", tc.source, name, args, ok)
		}
	}
}
