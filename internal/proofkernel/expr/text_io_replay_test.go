package expr

import (
	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"testing"
)

func TestTextIOReplayUsesCurrentVariableShape(t *testing.T) {
	names, syntax := policy.DefaultNamePolicy(), policy.DefaultSyntaxPolicy()
	reader := shapeTestSource{lines: []source.Line{{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN", Active: true}, {ID: 2, Line: 2, EndLine: 2, Text: "#DIM USER_X", Active: true}}}
	shapes, ok := source.CompileVariableShapes(source.Compile(reader, names), names, syntax, EngineEmueraEM)
	if !ok {
		t.Fatal("shape index")
	}
	shape, ok := shapes.Lookup("MAIN", "USER_X")
	if !ok {
		t.Fatal("shape")
	}
	declaration := source.Declaration{Kind: source.DeclarationArray, File: "main.erb", Line: 2, Name: "USER_X", Source: "#DIM USER_X", Digest: evidence.DigestText("#DIM USER_X"), Dimensions: []int{1}}
	proof, ok := evidence.IssueArrayDeclarationProof(evidence.ArrayDeclarationProofInput{Source: declaration.Source, SourceSHA256: declaration.Digest, File: declaration.File, Name: declaration.Name, Line: 2, Dimension: 1, Size: 1, Dimensions: []int{1}, PolicyRevision: names.Revision(), CatalogDigest: shape.CatalogDigest(), Authority: func() bool { return true }, Consumer: func(string) bool { return true }})
	if !ok {
		t.Fatal("proof")
	}
	declarations := sortReplayDeclarations{decls: map[string]source.Declaration{"USER_X": declaration}, proofs: map[string]evidence.ArrayDeclarationProof{"USER_X": proof}, shapes: map[string]source.VariableShapeCapability{"USER_X": shape}}
	fact := ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "USER_X", Value: Constant(1), Auth: "x", Present: true}
	c := ExprCertificate{Nodes: []ExprNode{{}, {Kind: ExprString, Provenance: LiteralProvenance, Symbol: "x"}, {Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)}, fact, {Kind: ExprBinary, Symbol: "/", Left: 2, Right: 3}, fact, {Kind: ExprUnary, Symbol: "--", Left: 5}, {Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "SAVETEXT", First: 0, Count: 3}}, Args: []uint32{1, 4, 6}, Root: 7, Source: `SAVETEXT("x",1/USER_X,--USER_X)`, Facts: factMap{"USER_X": {Value: Constant(1), Auth: "x"}}, FunctionOwner: "MAIN", NamePolicy: names, SyntaxPolicy: syntax, Profile: EngineEmueraEM, UseVerifierContracts: true, ArrayCatalogDigest: shape.CatalogDigest(), ArrayDeclarations: declarations, EvaluationSources: shapeTestContext{shape.CatalogDigest(), shape.FunctionIdentity()}}
	prefix := c
	prefix.Nodes = []ExprNode{{}, {Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)}, {Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "USER_X", Value: Constant(0), Auth: "x", Present: true}, {Kind: ExprBinary, Symbol: "/", Left: 1, Right: 2}, {Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "TOSTR", First: 0, Count: 1}, {Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)}, {Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "USER_X", Value: Constant(0), Auth: "x", Present: true}, {Kind: ExprUnary, Symbol: "++", Left: 6}, {Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "SAVETEXT", First: 1, Count: 3}}
	prefix.Args = []uint32{3, 4, 5, 7}
	prefix.Root = 8
	prefix.Source = `SAVETEXT(TOSTR(1/USER_X),1,++USER_X)`
	prefix.Facts = factMap{"USER_X": {Value: Constant(0), Auth: "x"}}
	if !HasZeroDivision(prefix) {
		t.Fatalf("first argument fault: early=%t prefix=%t valid=%t", textIOHasEarlyMutation(prefix), textIOPrefixZero(prefix), literalZeroDivisionConstructionValid(prefix, prefix.Root, make([]bool, len(prefix.Nodes))))
	}
	if !HasZeroDivision(c) {
		t.Fatal("post-decrement zero division was not proven")
	}
	c.Facts = &changingZeroDivisionFacts{}
	if HasZeroDivision(c) {
		t.Fatal("changing facts accepted")
	}
	c.Facts = factMap{"USER_X": {Value: Constant(1), Auth: "x"}}
	c.ArrayCatalogDigest = "other"
	if HasZeroDivision(c) {
		t.Fatal("foreign catalog accepted")
	}
	c.ArrayCatalogDigest = shape.CatalogDigest()
	c.Profile = EngineCommon
	if HasZeroDivision(c) {
		t.Fatal("profile-dependent fault accepted in common")
	}
}
