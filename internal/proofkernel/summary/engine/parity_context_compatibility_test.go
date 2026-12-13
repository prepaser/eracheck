package engine

import (
	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	value "github.com/prepaser/eracheck/internal/proofkernel/value"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func TestProofAuthorityCompatibilityUsesSemanticSnapshot(t *testing.T) {
	makeAuthority := func(extra bool) *graph.CFGAuthority {
		lines := []proofsource.Line{{ID: 1, Line: 1, EndLine: 1, Text: "@ABS", Active: true}}
		if extra {
			lines = append(lines, proofsource.Line{ID: 2, Line: 2, EndLine: 2, Text: "@OTHER", Active: true})
		}
		catalog := proofsource.CompileDeclarations(declarationCatalogReader{paths: []string{"MAIN.ERB"}, files: [][]proofsource.Line{lines}}, declarationCatalogPolicy())
		context := graph.NewContext(catalog)
		t.Cleanup(context.Release)
		return NewCFGAuthority(context, nil, value.EngineEmueraEM)
	}
	left, right := makeAuthority(false), makeAuthority(false)
	if !proofAuthorityCompatible(left, right) {
		t.Fatal("equivalent authority snapshots were rejected")
	}
	if proofAuthorityCompatible(left, makeAuthority(true)) {
		t.Fatal("changed authority snapshot was accepted")
	}
}

func TestSummaryExpressionRejectsAuthenticatedBuiltinShadowWithoutImport(t *testing.T) {
	policy := declarationCatalogPolicy()
	catalog := graph.NewContext(proofsource.CompileDeclarations(declarationCatalogReader{paths: []string{"MAIN.ERB"}, files: [][]proofsource.Line{{
		{ID: 1, Line: 1, EndLine: 1, Text: "@WRAP(ARG)", Active: true},
		{ID: 2, Line: 2, EndLine: 2, Text: "#FUNCTION", Active: true},
		{ID: 3, Line: 3, EndLine: 3, Text: "RETURNF ABS(1)", Active: true},
		{ID: 4, Line: 4, EndLine: 4, Text: "@abs(ARG)", Active: true},
		{ID: 5, Line: 5, EndLine: 5, Text: "#FUNCTION", Active: true},
		{ID: 6, Line: 6, EndLine: 6, Text: "RETURNF 0", Active: true},
	}}}, policy))
	t.Cleanup(catalog.Release)
	function := SummaryFunction{
		Name: "WRAP", Header: "@WRAP(ARG)", Parameters: []string{"ARG"}, RefParameters: []bool{false},
		NamePolicy: policy, SyntaxPolicy: defaultSyntaxPolicy(), Profile: value.EngineEmueraEM, Context: catalog,
		CFG:            graph.CFGCertificate{NamePolicy: policy, SyntaxPolicy: defaultSyntaxPolicy(), Profile: value.EngineEmueraEM, Nodes: []graph.Node{{Source: "RETURNF ABS(1)"}}},
		ClaimMayReturn: true, ClaimReturn: Constant(1), ClaimEffects: 0, ClaimUnknown: 0, ClaimWrites: 0,
		ClaimExpression: "ABS(1)", ClaimPure: true, RequestCapability: true,
	}
	result := VerifySummaryClaims([]SummaryFunction{function}, nil)["WRAP"]
	if result.Capability != nil && result.Fields&SummaryReturnValue != 0 {
		t.Fatal("builtin fallback survived an authenticated user shadow")
	}
}
