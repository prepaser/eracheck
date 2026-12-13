package claims

import (
	"testing"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func TestLiteralArrayAssignmentBoundsRequiresSourceAndShape(t *testing.T) {
	names := declarationCatalogPolicy()
	reader := declarationCatalogReader{paths: []string{"MAIN.ERB"}, files: [][]proofsource.Line{{
		{ID: 1, Line: 1, EndLine: 1, Active: true, Text: "@MAIN"},
		{ID: 2, Line: 2, EndLine: 2, Active: true, Text: "#DIM USER_A,8"},
		{ID: 3, Line: 3, EndLine: 3, Active: true, Text: "USER_A:8=1/0"},
	}}}
	catalog := proofsource.CompileDeclarations(reader, names)
	authority := engine.NewCFGAuthority(graph.NewContext(catalog), nil, EngineEmueraEM)
	shapes, ok := proofsource.CompileVariableShapes(catalog.SourceIndex(), names, authority.SyntaxPolicy(), EngineEmueraEM)
	if !ok {
		t.Fatal("variable shape catalog unavailable")
	}
	shape, ok := shapes.Lookup("MAIN", "USER_A")
	if !ok {
		t.Fatal("array shape unavailable")
	}
	declaration := proofsource.ArrayDeclarationWitness{
		Source: "#DIM USER_A,8", File: "MAIN.ERB", Line: 2, Name: "USER_A",
		Dimension: 1, Size: 8, Dimensions: []int{8}, Digest: sourceDigest("#DIM USER_A,8"),
	}
	declAuthority, ok := catalog.IssueArrayDeclaration("MAIN", declaration)
	if !ok {
		t.Fatal("array declaration unavailable")
	}
	declaration.SourceAuthority = &declAuthority
	target := ExprCertificate{
		Nodes: []ExprNode{{}, {Kind: ExprArray, Symbol: "USER_A", Count: 1}, {Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(8)}},
		Args:  []uint32{2}, Root: 1, Source: "USER_A:8", FunctionOwner: "MAIN",
		NamePolicy: names, SyntaxPolicy: authority.SyntaxPolicy(), Profile: EngineEmueraEM,
		EvaluationSources: columnEvaluationSource{statement: 3, source: "USER_A:8=1/0", digest: authority.SourceDigest(), function: shape.FunctionIdentity()},
	}
	index := ExprCertificate{
		Nodes: []ExprNode{{}, {Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(8)}},
		Root:  1, Source: "8", FunctionOwner: "MAIN", NamePolicy: names, SyntaxPolicy: authority.SyntaxPolicy(), Profile: EngineEmueraEM,
	}
	check := func(target, index ExprCertificate, statement uint32, name string, limit int, declaration proofsource.ArrayDeclarationWitness) bool {
		return CertifiesLiteralArrayAssignmentBounds(target, index, statement, "MAIN", name, limit, declaration, shape, authority)
	}
	if !check(target, index, 3, "USER_A", 8, declaration) {
		t.Fatal("valid construction failure rejected")
	}
	if check(target, index, 2, "USER_A", 8, declaration) || check(target, index, 3, "USER_B", 8, declaration) ||
		check(target, index, 3, "USER_A", 9, declaration) {
		t.Fatal("forged statement, target, or bound accepted")
	}
	wrongIndex := index
	wrongIndex.Source = "9"
	if check(target, wrongIndex, 3, "USER_A", 8, declaration) {
		t.Fatal("forged index source accepted")
	}
	wrongTarget := target
	wrongTarget.Source = "USER_A:9"
	if check(wrongTarget, index, 3, "USER_A", 8, declaration) {
		t.Fatal("forged assignment target accepted")
	}
	rhs := ExprCertificate{
		Nodes: []ExprNode{{}, {Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)},
			{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)}, {Kind: ExprBinary, Symbol: "/", Left: 1, Right: 2}},
		Root: 3, Source: "1/0", FunctionOwner: "MAIN", NamePolicy: names, SyntaxPolicy: authority.SyntaxPolicy(), Profile: EngineEmueraEM,
	}
	if !CertifiesArrayAssignmentConstructionStopsBeforeRuntime(target, rhs, 3, "MAIN", authority) {
		t.Fatal("literal RHS failure rejected")
	}
	wrongRHS := rhs
	wrongRHS.Source = "1/1"
	if CertifiesArrayAssignmentConstructionStopsBeforeRuntime(target, wrongRHS, 3, "MAIN", authority) ||
		CertifiesArrayAssignmentConstructionStopsBeforeRuntime(target, rhs, 2, "MAIN", authority) {
		t.Fatal("forged RHS or statement accepted")
	}
	reader.files[0][2].Text = "USER_A:0=1/0"
	if check(target, index, 3, "USER_A", 8, declaration) {
		t.Fatal("changed source retained authority")
	}
}
