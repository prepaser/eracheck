package expr

import (
	"strconv"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
)

func TestLiteralDivisionRejectsEarlierNumericReductionFailure(t *testing.T) {
	if strconv.IntSize != 64 {
		t.Skip("requires 64-bit integers")
	}
	for _, test := range []struct {
		name string
		make func(*legacyLoadReductionBuilder) uint32
	}{
		{"abs", func(b *legacyLoadReductionBuilder) uint32 {
			return b.call("ABS", b.binary("-", b.integer(-int(^uint(0)>>1)), b.integer(1)))
		}},
		{"divide", func(b *legacyLoadReductionBuilder) uint32 { return b.binary("/", b.integer(minInt()), b.integer(-1)) }},
		{"remainder", func(b *legacyLoadReductionBuilder) uint32 { return b.binary("%", b.integer(minInt()), b.integer(-1)) }},
		{"sqrt", func(b *legacyLoadReductionBuilder) uint32 { return b.call("SQRT", b.integer(-1)) }},
		{"cbrt", func(b *legacyLoadReductionBuilder) uint32 { return b.call("CBRT", b.integer(-1)) }},
		{"log", func(b *legacyLoadReductionBuilder) uint32 { return b.call("LOG", b.integer(0)) }},
		{"power", func(b *legacyLoadReductionBuilder) uint32 { return b.call("POWER", b.integer(0), b.integer(-1)) }},
		{"getbit", func(b *legacyLoadReductionBuilder) uint32 { return b.call("GETBIT", b.integer(0), b.integer(64)) }},
		{"unicode-byte", func(b *legacyLoadReductionBuilder) uint32 { return b.call("UNICODEBYTE", b.string("")) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			b := newLegacyLoadReductionBuilder()
			prior := test.make(b)
			zero := b.binary("/", b.integer(1), b.integer(0))
			root := b.binary("+", prior, zero)
			certificate := b.certificate(root)
			if HasLiteralZeroDivision(certificate) {
				t.Fatal("later zero division accepted after a failing reduction")
			}
			certificate.Root = b.binary("+", zero, prior)
			certificate.Nodes = b.nodes
			if !HasLiteralZeroDivision(certificate) {
				t.Fatal("earlier zero division was lost")
			}
		})
	}
}

func TestLiteralDivisionRequiresEarlierReductionToSucceed(t *testing.T) {
	for _, test := range []struct {
		pattern string
		want    bool
	}{
		{"[", false}, {".", true}, {"[a-z]+", true},
	} {
		b := newLegacyLoadReductionBuilder()
		left := b.call("STRCOUNT", b.string("x"), b.string(test.pattern))
		division := b.binary("/", b.integer(1), b.integer(0))
		root := b.binary("+", left, division)
		certificate := b.certificate(root)
		if got := HasLiteralZeroDivision(certificate); got != test.want {
			t.Fatalf("pattern=%q got=%v want=%v", test.pattern, got, test.want)
		}
		certificate.Root = b.binary("+", division, left)
		certificate.Nodes = b.nodes
		if !HasLiteralZeroDivision(certificate) {
			t.Fatalf("earlier literal zero lost for pattern %q", test.pattern)
		}
	}
}

func TestUnresolvedArrayKeywordBlocksLaterReduction(t *testing.T) {
	for _, test := range []struct {
		name, source string
		make         func(*legacyLoadReductionBuilder) uint32
	}{
		{"literal", `"missing"`, func(b *legacyLoadReductionBuilder) uint32 { return b.string("missing") }},
		{"repeat", `("missing"*1)`, func(b *legacyLoadReductionBuilder) uint32 { return b.binary("*", b.string("missing"), b.integer(1)) }},
		{"concat", `("mis"+"sing")`, func(b *legacyLoadReductionBuilder) uint32 { return b.binary("+", b.string("mis"), b.string("sing")) }},
		{"call", `TOSTR(123)`, func(b *legacyLoadReductionBuilder) uint32 { return b.call("TOSTR", b.integer(123)) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			for _, reverse := range []bool{false, true} {
				b := newLegacyLoadReductionBuilder()
				array := b.array("USER_A", test.make(b))
				condition, fallback := b.integer(0), b.integer(0)
				b.nodes = append(b.nodes, ExprNode{Kind: ExprConditional, Left: condition, Right: array, Third: fallback})
				branch := uint32(len(b.nodes) - 1)
				zero := b.binary("/", b.integer(1), b.integer(0))
				root := b.binary("+", branch, zero)
				source := `(0?USER_A:` + test.source + `#0)+1/0`
				if reverse {
					root = b.binary("+", zero, branch)
					source = `1/0+(0?USER_A:` + test.source + `#0)`
				}
				c := b.certificate(root)
				c.Source = source
				if got := HasLiteralZeroDivision(c); got != reverse {
					t.Errorf("%s: load zero=%v", source, got)
				}
				if got := HasZeroDivision(c); got != reverse {
					t.Errorf("%s: zero=%v", source, got)
				}
				if literalArrayReductionFails(c, c.Nodes[array]) || literalArrayReductionComplete(c, c.Nodes[array]) {
					t.Error("unresolved keyword was classified as definite failure or completion")
				}
			}
		})
	}
}

func TestRuntimeArrayKeywordDoesNotBlockConstruction(t *testing.T) {
	names, syntaxPolicy := policy.DefaultNamePolicy(), policy.DefaultSyntaxPolicy()
	reader := shapeTestSource{lines: []source.Line{
		{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN", Active: true},
		{ID: 2, Line: 2, EndLine: 2, Text: "#DIM USER_N", Active: true},
	}}
	catalog := source.Compile(reader, names)
	index, ok := source.CompileVariableShapes(catalog, names, syntaxPolicy, EngineEmueraEM)
	if !ok {
		t.Fatal("could not compile variable shapes")
	}
	shape, ok := index.Lookup("MAIN", "USER_N")
	if !ok {
		t.Fatal("could not issue variable shape")
	}
	b := newLegacyLoadReductionBuilder()
	b.nodes = append(b.nodes, ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "USER_N", Value: Constant(123), Auth: "n", Present: true})
	key := b.call("TOSTR", uint32(len(b.nodes)-1))
	array := b.array("USER_A", key)
	c := b.certificate(array)
	c.Facts = factMap{"USER_N": {Value: Constant(123), Auth: "n"}}
	c.FunctionOwner, c.NamePolicy, c.SyntaxPolicy = "MAIN", names, syntaxPolicy
	c.ArrayDeclarations = shapeTestReader{shape, true}
	c.EvaluationSources = shapeTestContext{shape.CatalogDigest(), shape.FunctionIdentity()}
	if !literalArrayReductionComplete(c, c.Nodes[array]) {
		t.Fatal("mutable keyword was treated as a construction constant")
	}
}

func TestRuntimeZeroRequiresSuccessfulEarlierConstruction(t *testing.T) {
	for _, test := range []struct {
		pattern string
		want    bool
	}{{"[", false}, {".", true}, {"(?z)", false}, {"(?=x)", true}} {
		pattern := test.pattern
		b := newLegacyLoadReductionBuilder()
		bad := b.call("STRCOUNT", b.string("x"), b.string(pattern))
		condition, fallback := b.integer(0), b.integer(0)
		b.nodes = append(b.nodes, ExprNode{Kind: ExprConditional, Left: condition, Right: bad, Third: fallback})
		conditional := uint32(len(b.nodes) - 1)
		zero := b.binary("/", b.integer(1), b.integer(0))
		root := b.binary("+", conditional, zero)
		certificate := b.certificate(root)
		certificate.Source = `(0?STRCOUNT("x","` + pattern + `")#0)+1/0`
		if !VerifySourceExpression(certificate.Source, certificate) {
			t.Fatal("source did not match the certificate")
		}
		if got := HasZeroDivision(certificate); got != test.want {
			t.Fatalf("pattern=%q got=%v", pattern, got)
		}
		certificate.Root = b.binary("+", zero, conditional)
		certificate.Nodes = b.nodes
		certificate.Source = `1/0+(0?STRCOUNT("x","` + pattern + `")#0)`
		if !HasZeroDivision(certificate) {
			t.Fatalf("earlier zero was lost for pattern %q", pattern)
		}
	}
}

func TestMetadataReductionKeepsRuntimeConditionalLazy(t *testing.T) {
	for _, condition := range []int{0, 1} {
		b := newLegacyLoadReductionBuilder()
		b.nodes = append(b.nodes, ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "ITEMPRICE", Value: Unknown(), Auth: "item", Present: true})
		target := uint32(len(b.nodes) - 1)
		name := b.string("KEY")
		bad := b.call("STRCOUNT", b.string("x"), b.string("["))
		conditionID, fallback := b.integer(condition), b.integer(0)
		b.nodes = append(b.nodes, ExprNode{Kind: ExprConditional, Left: conditionID, Right: bad, Third: fallback})
		conditional := uint32(len(b.nodes) - 1)
		zero := b.binary("/", b.integer(1), b.integer(0))
		selector := b.binary("+", conditional, zero)
		root := b.call("GETNUM", target, name, selector)
		certificate := b.certificate(root)
		certificate.Source = `GETNUM(ITEMPRICE,"KEY",(` + strconv.Itoa(condition) + `?STRCOUNT("x","[")#0)+1/0)`
		certificate.Facts = factMap{"ITEMPRICE": {Value: Unknown(), Auth: "item"}}
		if !VerifySourceExpression(certificate.Source, certificate) {
			t.Fatal("source did not match the certificate")
		}
		if got := HasLiteralZeroDivision(certificate); got != (condition == 0) {
			t.Fatalf("condition=%d got=%v", condition, got)
		}
	}
}

func TestLiteralDivisionNonfoldablePrefixRequiresSourceShape(t *testing.T) {
	names, syntaxPolicy := policy.DefaultNamePolicy(), policy.DefaultSyntaxPolicy()
	makeShape := func(declaration string) source.VariableShapeCapability {
		reader := shapeTestSource{lines: []source.Line{
			{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN", Active: true},
			{ID: 2, Line: 2, EndLine: 2, Text: declaration, Active: true},
		}}
		catalog := source.Compile(reader, names)
		index, ok := source.CompileVariableShapes(catalog, names, syntaxPolicy, EngineEmueraEM)
		if !ok {
			t.Fatal("could not compile variable shapes")
		}
		shape, ok := index.Lookup("MAIN", "USER_C")
		if !ok {
			t.Fatal("could not issue variable shape")
		}
		return shape
	}
	mutable := makeShape("#DIMS USER_C")
	constant := makeShape(`#DIMS CONST USER_C = "x"`)
	b := newLegacyLoadReductionBuilder()
	b.nodes = append(b.nodes, ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "USER_C", Value: String("x"), Auth: "c", Present: true})
	variable := uint32(len(b.nodes) - 1)
	left := b.call("STRCOUNT", variable, b.string("["))
	root := b.binary("+", left, b.binary("/", b.integer(1), b.integer(0)))
	certificate := b.certificate(root)
	certificate.Source = `STRCOUNT(USER_C,"[")+1/0`
	certificate.Facts = factMap{"USER_C": {Value: String("x"), Auth: "c"}}
	certificate.FunctionOwner, certificate.NamePolicy, certificate.SyntaxPolicy = "MAIN", names, syntaxPolicy
	for _, test := range []struct {
		name  string
		shape source.VariableShapeCapability
		ctx   shapeTestContext
		want  bool
	}{
		{"mutable", mutable, shapeTestContext{mutable.CatalogDigest(), mutable.FunctionIdentity()}, true},
		{"constant", constant, shapeTestContext{constant.CatalogDigest(), constant.FunctionIdentity()}, false},
		{"foreign", mutable, shapeTestContext{mutable.CatalogDigest(), "other:1:@MAIN"}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			current := certificate
			current.ArrayDeclarations = shapeTestReader{test.shape, true}
			current.EvaluationSources = test.ctx
			if got := HasLiteralZeroDivision(current); got != test.want {
				t.Fatalf("literal division=%v want=%v", got, test.want)
			}
		})
	}
	numeric := makeShape("#DIM USER_C")
	b = newLegacyLoadReductionBuilder()
	b.nodes = append(b.nodes, ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "USER_C", Value: Constant(-1), Auth: "c", Present: true})
	variable = uint32(len(b.nodes) - 1)
	left = b.call("SQRT", variable)
	root = b.binary("+", left, b.binary("/", b.integer(1), b.integer(0)))
	certificate = b.certificate(root)
	certificate.Source = "SQRT(USER_C)+1/0"
	certificate.Facts = factMap{"USER_C": {Value: Constant(-1), Auth: "c"}}
	certificate.FunctionOwner, certificate.NamePolicy, certificate.SyntaxPolicy = "MAIN", names, syntaxPolicy
	certificate.ArrayDeclarations = shapeTestReader{numeric, true}
	certificate.EvaluationSources = shapeTestContext{numeric.CatalogDigest(), numeric.FunctionIdentity()}
	if !HasLiteralZeroDivision(certificate) {
		t.Fatal("runtime-only mutable SQRT prevented the construction-time zero proof")
	}
}
