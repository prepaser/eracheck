package expr

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
)

func TestLiteralArrayConstructionUsesAuthenticatedShapes(t *testing.T) {
	for _, test := range []struct {
		name, declaration      string
		dimensions             []int
		stringType, character  bool
		selectors              []int
		arityValid, boundsFail bool
	}{
		{"string excess", "#DIMS M,1", []int{1}, true, false, []int{0, 0}, false, false},
		{"string valid", "#DIMS M,1", []int{1}, true, false, []int{0}, true, false},
		{"string bounds", "#DIMS M,1", []int{1}, true, false, []int{1}, true, true},
		{"rank three missing", "#DIM M,1,2,3", []int{1, 2, 3}, false, false, []int{0, 0}, false, false},
		{"rank three valid", "#DIM M,1,2,3", []int{1, 2, 3}, false, false, []int{0, 1, 2}, true, false},
		{"rank three bounds", "#DIM M,1,2,3", []int{1, 2, 3}, false, false, []int{0, 2, 0}, true, true},
		{"character selector", "#DIM CHARADATA M,1", []int{1}, false, true, []int{1}, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			decl := source.Declaration{Kind: source.DeclarationArray, File: "main.erb", Line: 1, Name: "M", Source: test.declaration, Digest: evidence.DigestText(test.declaration), Dimensions: test.dimensions, StringType: test.stringType, CharacterData: test.character}
			proof, ok := evidence.IssueArrayDeclarationProof(evidence.ArrayDeclarationProofInput{Source: decl.Source, SourceSHA256: decl.Digest, File: decl.File, Name: decl.Name, Line: 1, Dimension: len(decl.Dimensions), Size: decl.Dimensions[0], Dimensions: decl.Dimensions, String: decl.StringType, CharacterData: decl.CharacterData, PolicyRevision: policy.DefaultNamePolicy().Revision(), CatalogDigest: "test", Authority: func() bool { return true }, Consumer: func(string) bool { return true }})
			if !ok {
				t.Fatal("declaration proof not issued")
			}
			b := newLegacyLoadReductionBuilder()
			var selectors []uint32
			for _, value := range test.selectors {
				selectors = append(selectors, b.integer(value))
			}
			id := b.array("M", selectors...)
			c := b.certificate(id)
			c.ArrayDeclarations = matrixDeclarationProofs{declaration: decl, proof: proof}
			c.ArrayCatalogDigest = "test"
			c.NamePolicy = policy.DefaultNamePolicy()
			args, _ := nodeArgs(c, c.Nodes[id])
			if got := literalArrayArityValid(c, c.Nodes[id], args); got != test.arityValid {
				t.Fatalf("arity valid = %v, want %v", got, test.arityValid)
			}
			if got := literalArrayReductionFails(c, c.Nodes[id]); got != test.boundsFail {
				t.Fatalf("bounds failure = %v, want %v", got, test.boundsFail)
			}
			c.ArrayCatalogDigest = "other"
			if !literalArrayArityValid(c, c.Nodes[id], args) || literalArrayReductionFails(c, c.Nodes[id]) {
				t.Fatal("foreign declaration authorized construction checks")
			}
		})
	}
}

func TestLiteralArraySelectorReductionOrder(t *testing.T) {
	declaration := source.Declaration{Kind: source.DeclarationArray, File: "main.erb", Line: 1, Name: "M", Source: "#DIM M,1,1", Dimensions: []int{1, 1}}
	declaration.Digest = evidence.DigestText(declaration.Source)
	proof, ok := evidence.IssueArrayDeclarationProof(evidence.ArrayDeclarationProofInput{Source: declaration.Source, SourceSHA256: declaration.Digest, File: declaration.File, Name: declaration.Name, Line: 1, Dimension: 2, Size: 1, Dimensions: declaration.Dimensions, PolicyRevision: policy.DefaultNamePolicy().Revision(), CatalogDigest: "test", Authority: func() bool { return true }, Consumer: func(string) bool { return true }})
	if !ok {
		t.Fatal("declaration proof not issued")
	}
	for _, test := range []struct {
		name, key, expression string
		numeric, reverse      bool
		want                  bool
		issue                 literalReductionIssue
	}{
		{"missing", "missing", `M:"missing":(1/0)`, false, false, false, unknownReductionIssue},
		{"known without catalog", "known", `M:"known":(1/0)`, false, false, false, unknownReductionIssue},
		{"empty", "", `M:"":(1/0)`, false, false, false, otherReductionIssue},
		{"numeric bounds", "", `M:100:(1/0)`, true, false, true, zeroReductionIssue},
		{"reversed", "missing", `M:(1/0):"missing"`, false, true, true, zeroReductionIssue},
	} {
		t.Run(test.name, func(t *testing.T) {
			b := newLegacyLoadReductionBuilder()
			key := b.string(test.key)
			if test.numeric {
				key = b.integer(100)
			}
			zero := b.binary("/", b.integer(1), b.integer(0))
			first, second := key, zero
			if test.reverse {
				first, second = zero, key
			}
			root := b.array("M", first, second)
			c := b.certificate(root)
			c.Source = test.expression
			c.ArrayDeclarations = matrixDeclarationProofs{declaration: declaration, proof: proof}
			c.ArrayCatalogDigest = "test"
			c.NamePolicy = policy.DefaultNamePolicy()
			if got := HasLiteralZeroDivision(c); got != test.want {
				t.Errorf("literal zero = %v, want %v", got, test.want)
			}
			if got := HasZeroDivision(c); got != test.want {
				t.Errorf("zero = %v, want %v", got, test.want)
			}
			withoutSource := c
			withoutSource.Source = ""
			if got := HasZeroDivision(withoutSource); got != test.want {
				t.Errorf("zero without source = %v, want %v", got, test.want)
			}
			if got := literalReductionFirstIssue(c, root, make([]bool, len(c.Nodes)), make([]uint8, len(c.Nodes)*2), true); got != test.issue {
				t.Errorf("first issue = %v, want %v", got, test.issue)
			}
			if test.name == "empty" {
				foreign := c.Nodes[root]
				foreign.Symbol = "OTHER"
				if got := literalArraySelectorIssue(c, foreign, first); got != unknownReductionIssue {
					t.Errorf("foreign array issue = %v, want unknown", got)
				}
				c.ArrayCatalogDigest = "foreign"
				if got := literalReductionFirstIssue(c, root, make([]bool, len(c.Nodes)), make([]uint8, len(c.Nodes)*2), true); got != unknownReductionIssue {
					t.Errorf("foreign declaration issue = %v, want unknown", got)
				}
			}
		})
	}
}

func TestMutableArraySelectorDoesNotBlockLaterReduction(t *testing.T) {
	names, syntax := policy.DefaultNamePolicy(), policy.DefaultSyntaxPolicy()
	reader := shapeTestSource{lines: []source.Line{
		{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN", Active: true},
		{ID: 2, Line: 2, EndLine: 2, Text: "#DIM USER_N", Active: true},
	}}
	catalog := source.Compile(reader, names)
	index, ok := source.CompileVariableShapes(catalog, names, syntax, EngineEmueraEM)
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
	zero := b.binary("/", b.integer(1), b.integer(0))
	root := b.array("M", key, zero)
	c := b.certificate(root)
	c.Source = `M:TOSTR(USER_N):(1/0)`
	c.Facts = factMap{"USER_N": {Value: Constant(123), Auth: "n"}}
	c.FunctionOwner, c.NamePolicy, c.SyntaxPolicy = "MAIN", names, syntax
	c.ArrayDeclarations = shapeTestReader{shape, true}
	c.EvaluationSources = shapeTestContext{shape.CatalogDigest(), shape.FunctionIdentity()}
	if !HasLiteralZeroDivision(c) {
		t.Error("mutable key suppressed the later literal division")
	}
	if got := literalReductionFirstIssue(c, root, make([]bool, len(c.Nodes)), make([]uint8, len(c.Nodes)*2), true); got != zeroReductionIssue {
		t.Errorf("first issue = %v, want zero", got)
	}
	c.EvaluationSources = shapeTestContext{shape.CatalogDigest(), "other:1:@MAIN"}
	if got := literalReductionFirstIssue(c, root, make([]bool, len(c.Nodes)), make([]uint8, len(c.Nodes)*2), true); got != unknownReductionIssue {
		t.Errorf("foreign function issue = %v, want unknown", got)
	}
}

func TestRuntimeArraySelectorConversionBeforeDivision(t *testing.T) {
	names, syntax := policy.DefaultNamePolicy(), policy.DefaultSyntaxPolicy()
	reader := shapeTestSource{lines: []source.Line{
		{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN", Active: true},
		{ID: 2, Line: 2, EndLine: 2, Text: "#DIMS USER_S", Active: true},
	}}
	index, ok := source.CompileVariableShapes(source.Compile(reader, names), names, syntax, EngineEmueraEM)
	if !ok {
		t.Fatal("could not compile variable shapes")
	}
	shape, ok := index.Lookup("MAIN", "USER_S")
	if !ok {
		t.Fatal("could not issue variable shape")
	}
	for _, reverse := range []bool{false, true} {
		b := newLegacyLoadReductionBuilder()
		b.nodes = append(b.nodes, ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "USER_S", Value: String("missing"), Auth: "s", Present: true})
		key := uint32(len(b.nodes) - 1)
		b.nodes = append(b.nodes, ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "USER_N", Value: Constant(0), Auth: "n", Present: true})
		divisor := uint32(len(b.nodes) - 1)
		zero := b.binary("/", b.integer(1), divisor)
		first, second, text := key, zero, `M:USER_S:(1/USER_N)`
		if reverse {
			first, second, text = zero, key, `M:(1/USER_N):USER_S`
		}
		root := b.array("M", first, second)
		c := b.certificate(root)
		c.Source = text
		c.Facts = factMap{"USER_S": {Value: String("missing"), Auth: "s"}, "USER_N": {Value: Constant(0), Auth: "n"}}
		c.FunctionOwner, c.NamePolicy, c.SyntaxPolicy = "MAIN", names, syntax
		c.ArrayDeclarations = shapeTestReader{shape, true}
		c.EvaluationSources = shapeTestContext{shape.CatalogDigest(), shape.FunctionIdentity()}
		if got := HasZeroDivision(c); got != reverse {
			t.Errorf("%s: zero=%v, want %v", text, got, reverse)
		}
	}
}
