package claims

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func TestCompoundStringRepeatRequiresBoundSource(t *testing.T) {
	names := declarationCatalogPolicy()
	reader := declarationCatalogReader{paths: []string{"MAIN.ERB"}, files: [][]proofsource.Line{{
		{ID: 1, Line: 1, EndLine: 1, Active: true, Text: "@MAIN"},
		{ID: 2, Line: 2, EndLine: 2, Active: true, Text: "#DIMS USER_A"},
		{ID: 3, Line: 3, EndLine: 3, Active: true, Text: "USER_A *= 10000"},
	}}}
	catalog := proofsource.CompileDeclarations(reader, names)
	authority := engine.NewCFGAuthority(graph.NewContext(catalog), nil, EngineEmueraEM)
	shapes, ok := proofsource.CompileVariableShapes(catalog.SourceIndex(), names, authority.SyntaxPolicy(), EngineEmueraEM)
	if !ok {
		t.Fatal("variable shape catalog unavailable")
	}
	shape, ok := shapes.Lookup("MAIN", "USER_A")
	if !ok {
		t.Fatal("scalar shape unavailable")
	}
	context := columnEvaluationSource{statement: 3, source: "USER_A *= 10000", digest: authority.SourceDigest(), function: shape.FunctionIdentity()}
	target := ExprCertificate{
		Nodes: []ExprNode{{}, {Kind: ExprFact, Symbol: "USER_A", Provenance: MutableFactProvenance}},
		Root:  1, Source: "USER_A", FunctionOwner: "MAIN", NamePolicy: names,
		SyntaxPolicy: authority.SyntaxPolicy(), Profile: EngineEmueraEM, EvaluationSources: context,
	}
	rhs := ExprCertificate{
		Nodes: []ExprNode{{}, {Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(10000)}},
		Root:  1, Source: "10000", FunctionOwner: "MAIN", NamePolicy: names,
		SyntaxPolicy: authority.SyntaxPolicy(), Profile: EngineEmueraEM, EvaluationSources: context,
	}
	check := func(target, rhs ExprCertificate, stmt uint32) bool {
		_, ok := VerifyCompoundStringRepeat(target, rhs, stmt, "MAIN", "USER_A", proofsource.ArrayDeclarationWitness{}, shape, authority)
		return ok
	}
	if !check(target, rhs, 3) {
		t.Fatal("source-bound invalid repeat was rejected")
	}
	invalidRHS := rhs
	invalidRHS.Nodes = append([]expr.ExprNode(nil), rhs.Nodes...)
	invalidRHS.Nodes[1].Value = Constant(9999)
	if check(target, invalidRHS, 3) || check(target, rhs, 2) {
		t.Fatal("forged value or statement was accepted")
	}
	changedTarget := target
	changedTarget.Source = "OTHER"
	if check(changedTarget, rhs, 3) {
		t.Fatal("forged target was accepted")
	}
}

func TestCompoundStringRepeatChecksArrayBounds(t *testing.T) {
	names := declarationCatalogPolicy()
	reader := declarationCatalogReader{paths: []string{"MAIN.ERB"}, files: [][]proofsource.Line{{
		{ID: 1, Line: 1, EndLine: 1, Active: true, Text: "@MAIN"},
		{ID: 2, Line: 2, EndLine: 2, Active: true, Text: "#DIMS USER_A,2,3,4"},
		{ID: 3, Line: 3, EndLine: 3, Active: true, Text: "USER_A:1:2:3 *= 10000"},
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
		Source: "#DIMS USER_A,2,3,4", File: "MAIN.ERB", Line: 2, Name: "USER_A", String: true,
		Dimension: 3, Size: 2, Dimensions: []int{2, 3, 4}, Digest: sourceDigest("#DIMS USER_A,2,3,4"),
	}
	declAuthority, ok := catalog.IssueArrayDeclaration("MAIN", declaration)
	if !ok {
		t.Fatal("array declaration unavailable")
	}
	declaration.SourceAuthority = &declAuthority
	context := columnEvaluationSource{statement: 3, source: "USER_A:1:2:3 *= 10000", digest: authority.SourceDigest(), function: shape.FunctionIdentity()}
	target := ExprCertificate{
		Nodes: []ExprNode{{}, {Kind: ExprArray, Symbol: "USER_A", Count: 3},
			{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)},
			{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(2)},
			{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(3)}},
		Args: []uint32{2, 3, 4}, Root: 1, Source: "USER_A:1:2:3", FunctionOwner: "MAIN",
		NamePolicy: names, SyntaxPolicy: authority.SyntaxPolicy(), Profile: EngineEmueraEM, EvaluationSources: context,
	}
	rhs := ExprCertificate{
		Nodes: []ExprNode{{}, {Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(10000)}},
		Root:  1, Source: "10000", FunctionOwner: "MAIN", NamePolicy: names,
		SyntaxPolicy: authority.SyntaxPolicy(), Profile: EngineEmueraEM, EvaluationSources: context,
	}
	check := func(target ExprCertificate, declaration proofsource.ArrayDeclarationWitness) bool {
		_, ok := VerifyCompoundStringRepeat(target, rhs, 3, "MAIN", "USER_A", declaration, shape, authority)
		return ok
	}
	if !check(target, declaration) {
		t.Fatal("in-bounds array write was rejected")
	}
	wrong := target
	wrong.Nodes = append([]expr.ExprNode(nil), target.Nodes...)
	wrong.Nodes[4].Value = Constant(4)
	if check(wrong, declaration) {
		t.Fatal("forged array index was accepted")
	}
	declaration.String = false
	if check(target, declaration) {
		t.Fatal("numeric declaration was accepted")
	}
}
