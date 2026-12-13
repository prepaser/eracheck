package claims

import (
	"testing"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func TestArrayAssignmentSpanAuthenticatesOperands(t *testing.T) {
	names := declarationCatalogPolicy()
	reader := declarationCatalogReader{paths: []string{"MAIN.ERB"}, files: [][]proofsource.Line{{
		{ID: 1, Line: 1, EndLine: 1, Active: true, Text: "@MAIN"},
		{ID: 2, Line: 2, EndLine: 2, Active: true, Text: "#DIM USER_A,4"},
		{ID: 3, Line: 3, EndLine: 3, Active: true, Text: "USER_A:2=1,2,3"},
	}}}
	catalog := proofsource.CompileDeclarations(reader, names)
	authority := engine.NewCFGAuthority(graph.NewContext(catalog), nil, EngineEmueraEM)
	shapes, ok := proofsource.CompileVariableShapes(catalog.SourceIndex(), names, authority.SyntaxPolicy(), EngineEmueraEM)
	if !ok {
		t.Fatal("variable shapes unavailable")
	}
	shape, ok := shapes.Lookup("MAIN", "USER_A")
	if !ok {
		t.Fatal("array shape unavailable")
	}
	declaration := proofsource.ArrayDeclarationWitness{
		Source: "#DIM USER_A,4", File: "MAIN.ERB", Line: 2, Name: "USER_A",
		Dimension: 1, Size: 4, Dimensions: []int{4}, Digest: sourceDigest("#DIM USER_A,4"),
	}
	declAuthority, ok := catalog.IssueArrayDeclaration("MAIN", declaration)
	if !ok {
		t.Fatal("array declaration unavailable")
	}
	declaration.SourceAuthority = &declAuthority
	constant := func(source string, value int) ExprCertificate {
		return ExprCertificate{
			Nodes: []ExprNode{{}, {Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(value)}},
			Root:  1, Source: source, FunctionOwner: "MAIN", NamePolicy: names, SyntaxPolicy: authority.SyntaxPolicy(), Profile: EngineEmueraEM,
		}
	}
	index := constant("2", 2)
	target := ExprCertificate{
		Nodes: []ExprNode{{}, {Kind: ExprArray, Symbol: "USER_A", Count: 1}, {Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(2)}},
		Args:  []uint32{2}, Root: 1, Source: "USER_A:2", FunctionOwner: "MAIN", NamePolicy: names, SyntaxPolicy: authority.SyntaxPolicy(), Profile: EngineEmueraEM,
		EvaluationSources: columnEvaluationSource{statement: 3, source: "USER_A:2=1,2,3", digest: authority.SourceDigest(), function: shape.FunctionIdentity()},
	}
	values := []ExprCertificate{constant("1", 1), constant("2", 2), constant("3", 3)}
	check := func(index ExprCertificate, values []ExprCertificate, limit int) bool {
		_, _, ok := CertifiesArrayAssignmentSpan(target, index, values, []ExprCertificate{index}, nil, 3, "MAIN", "USER_A", limit, declaration, shape, authority, false)
		return ok
	}
	if !check(index, values, 4) {
		t.Fatal("valid overflowing assignment rejected")
	}
	wrong := append([]ExprCertificate(nil), values...)
	wrong[1] = constant("3", 3)
	if check(index, wrong, 4) || check(index, values[:2], 4) || check(constant("3", 3), values, 4) || check(index, values, 5) {
		t.Fatal("forged operands or limit accepted")
	}
}
