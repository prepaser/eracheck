package expr

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
)

type sortReplayDeclarations struct {
	decls  map[string]source.Declaration
	proofs map[string]evidence.ArrayDeclarationProof
	shapes map[string]source.VariableShapeCapability
}

func (d sortReplayDeclarations) LookupArrayDeclaration(name string) (source.Declaration, bool) {
	v, ok := d.decls[name]
	return v, ok
}
func (d sortReplayDeclarations) LookupArrayDeclarationProof(name string) (evidence.ArrayDeclarationProof, bool) {
	v, ok := d.proofs[name]
	return v, ok
}
func (d sortReplayDeclarations) LookupVariableShape(name string) (source.VariableShapeCapability, uint32, bool) {
	v, ok := d.shapes[name]
	return v, 7, ok
}

func TestArrayMSortReplayFactAndAuthority(t *testing.T) {
	names, syntax := policy.DefaultNamePolicy(), policy.DefaultSyntaxPolicy()
	reader := shapeTestSource{lines: []source.Line{{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN", Active: true}, {ID: 2, Line: 2, EndLine: 2, Text: "#DIM USER_X", Active: true}, {ID: 3, Line: 3, EndLine: 3, Text: "#DIMS USER_NAMES,1", Active: true}}}
	catalog := source.Compile(reader, names)
	shapes, ok := source.CompileVariableShapes(catalog, names, syntax, EngineEmueraEM)
	if !ok {
		t.Fatal("shape index")
	}
	shape, ok := shapes.Lookup("MAIN", "USER_X")
	if !ok {
		t.Fatal("shape lookup")
	}
	declaration := source.Declaration{Kind: source.DeclarationArray, File: "main.erb", Line: 2, Name: "USER_X", Source: "#DIM USER_X", Digest: evidence.DigestText("#DIM USER_X"), Dimensions: []int{1}}
	proof, ok := evidence.IssueArrayDeclarationProof(evidence.ArrayDeclarationProofInput{Source: declaration.Source, SourceSHA256: declaration.Digest, File: declaration.File, Name: declaration.Name, Line: 2, Dimension: 1, Size: 1, Dimensions: []int{1}, PolicyRevision: names.Revision(), CatalogDigest: shape.CatalogDigest(), Authority: func() bool { return true }, Consumer: func(string) bool { return true }})
	if !ok {
		t.Fatal("proof")
	}
	listShape, ok := shapes.Lookup("MAIN", "USER_NAMES")
	if !ok {
		t.Fatal("list shape")
	}
	list := source.Declaration{Kind: source.DeclarationArray, File: "main.erb", Line: 3, Name: "USER_NAMES", Source: "#DIMS USER_NAMES,1", Digest: evidence.DigestText("#DIMS USER_NAMES,1"), Dimensions: []int{1}, StringType: true}
	listProof, ok := evidence.IssueArrayDeclarationProof(evidence.ArrayDeclarationProofInput{Source: list.Source, SourceSHA256: list.Digest, File: list.File, Name: list.Name, Line: 3, Dimension: 1, Size: 1, Dimensions: []int{1}, String: true, PolicyRevision: names.Revision(), CatalogDigest: shape.CatalogDigest(), Authority: func() bool { return true }, Consumer: func(string) bool { return true }})
	if !ok {
		t.Fatal("list proof")
	}
	declarations := sortReplayDeclarations{decls: map[string]source.Declaration{"USER_X": declaration, "USER_NAMES": list}, proofs: map[string]evidence.ArrayDeclarationProof{"USER_X": proof, "USER_NAMES": listProof}, shapes: map[string]source.VariableShapeCapability{"USER_X": shape, "USER_NAMES": listShape}}
	fact := ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "USER_X", Value: Constant(0), Auth: "x", Present: true}
	c := ExprCertificate{Nodes: []ExprNode{{}, fact, {Kind: ExprUnary, Symbol: "++", Left: 1}, {Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)}, fact, {Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)}, {Kind: ExprBinary, Symbol: "-", Left: 4, Right: 5}, {Kind: ExprBinary, Symbol: "/", Left: 3, Right: 6}, {Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "TOSTR", First: 0, Count: 1}, {Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "USER_NAMES"}, {Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "ARRAYMSORTEX", First: 1, Count: 4}}, Args: []uint32{7, 8, 9, 2, 3}, Root: 10, Source: "ARRAYMSORTEX(TOSTR(1/(USER_X-1)),USER_NAMES,++USER_X,1)", Facts: factMap{"USER_X": {Value: Constant(0), Auth: "x"}}, FunctionOwner: "MAIN", NamePolicy: names, SyntaxPolicy: syntax, Profile: EngineEmueraEM, UseVerifierContracts: true, ArrayCatalogDigest: shape.CatalogDigest(), ArrayDeclarations: declarations, EvaluationSources: shapeTestContext{shape.CatalogDigest(), shape.FunctionIdentity()}}
	if !HasZeroDivision(c) {
		t.Fatal("valid proof rejected")
	}
	c.ArrayCatalogDigest = "foreign"
	if HasZeroDivision(c) {
		t.Fatal("mixed catalog accepted")
	}
	c.ArrayCatalogDigest = shape.CatalogDigest()
	c.Facts = &changingZeroDivisionFacts{}
	if HasZeroDivision(c) {
		t.Fatal("changing fact accepted")
	}
	c.Facts = factMap{"USER_X": {Value: Constant(0), Auth: "x"}}
	c.ArrayDeclarations = nil
	if HasZeroDivision(c) {
		t.Fatal("missing authority accepted")
	}
}
