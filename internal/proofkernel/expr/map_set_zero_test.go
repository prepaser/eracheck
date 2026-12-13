package expr

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
)

func TestMapSetZeroAfterKeyRequiresMatchingEvidence(t *testing.T) {
	names, syntax := policy.DefaultNamePolicy(), policy.DefaultSyntaxPolicy()
	reader := shapeTestSource{lines: []source.Line{
		{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN", Active: true},
		{ID: 2, Line: 2, EndLine: 2, Text: "#DIM USER_Z", Active: true},
	}}
	catalog := source.Compile(reader, names)
	shapes, ok := source.CompileVariableShapes(catalog, names, syntax, EngineEmueraEM)
	if !ok {
		t.Fatal("shape index")
	}
	shape, ok := shapes.Lookup("MAIN", "USER_Z")
	if !ok {
		t.Fatal("shape lookup")
	}
	resource, ok := resourceStateResultFactKey("map", String("d"), EngineEmueraEM)
	if !ok {
		t.Fatal("resource key")
	}
	fact := ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "USER_Z", Value: Constant(1), Auth: "z", Present: true}
	c := ExprCertificate{
		Nodes: []ExprNode{
			{}, {Kind: ExprString, Provenance: LiteralProvenance, Symbol: "d", Value: String("d")},
			fact, {Kind: ExprUnary, Symbol: "--", Left: 2},
			{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "TOSTR", First: 0, Count: 1},
			{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)}, fact,
			{Kind: ExprBinary, Symbol: "/", Left: 5, Right: 6},
			{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "TOSTR", First: 1, Count: 1},
			{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "MAP_SET", First: 2, Count: 3, Left: 10},
			{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: resource, Value: Constant(1), Auth: "resource", Present: true},
		},
		Args: []uint32{3, 7, 1, 4, 8}, Root: 9,
		Source:        `MAP_SET("d",TOSTR(--USER_Z),TOSTR(1/USER_Z))`,
		Facts:         factMap{"USER_Z": {Value: Constant(1), Auth: "z"}, resource: {Value: Constant(1), Auth: "resource"}},
		FunctionOwner: "MAIN", NamePolicy: names, SyntaxPolicy: syntax, Profile: EngineEmueraEM, UseVerifierContracts: true,
		ArrayCatalogDigest: shape.CatalogDigest(), ArrayDeclarations: sortReplayDeclarations{shapes: map[string]source.VariableShapeCapability{"USER_Z": shape}},
		EvaluationSources: shapeTestContext{shape.CatalogDigest(), shape.FunctionIdentity()},
	}
	if !HasZeroDivision(c) {
		t.Fatal("valid sequential fault rejected")
	}
	c.ArrayCatalogDigest = "foreign"
	if HasZeroDivision(c) {
		t.Fatal("foreign declaration authority accepted")
	}
	c.ArrayCatalogDigest = shape.CatalogDigest()
	c.Facts = factMap{"USER_Z": {Value: Constant(1), Auth: "z"}, resource: {Value: Constant(0), Auth: "resource"}}
	if HasZeroDivision(c) {
		t.Fatal("mismatched resource state accepted")
	}
}
