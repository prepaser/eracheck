package claims

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func TestBitConstructionFailureBindsSource(t *testing.T) {
	texts := []string{"@MAIN", "#DIM USER_N", "SETBIT USER_N,0,64", "RETURN"}
	lines := make([]proofsource.Line, len(texts))
	for i, text := range texts {
		lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
	}
	catalog := newForExecutionTestCatalog(t, map[string][]proofsource.Line{"MAIN.ERB": lines})
	authority := engine.NewCFGAuthority(graph.NewContext(catalog), nil, EngineEmueraEM)
	function, ok := engine.CurrentSourceFunction(authority, "MAIN")
	if !ok {
		t.Fatal("missing function")
	}
	shapes, ok := proofsource.CompileVariableShapes(catalog.SourceIndex(), function.NamePolicy, function.SyntaxPolicy, function.Profile)
	if !ok {
		t.Fatal("missing shapes")
	}
	shape, ok := shapes.LookupAt("MAIN", "USER_N", function.CFG.FunctionIdentity)
	if !ok {
		t.Fatal("missing target")
	}
	location := columnEvaluationSource{statement: 3, source: texts[2], digest: authority.SourceDigest(), function: function.CFG.FunctionIdentity}
	certificate := func(text string, value int) expr.ExprCertificate {
		return expr.ExprCertificate{Source: text, Root: 1, Nodes: []ExprNode{{}, {Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(value)}},
			FunctionOwner: "MAIN", Profile: function.Profile, NamePolicy: function.NamePolicy, SyntaxPolicy: function.SyntaxPolicy, EvaluationSources: location}
	}
	operands := []ExprCertificate{certificate("0", 0), certificate("64", 64)}
	if !BitConstructionFailure(operands, shape, 3, authority, 2) {
		t.Fatal("source-bound bit range failure was rejected")
	}
	if BitConstructionFailure(operands, shape, 3, authority, 1) || BitConstructionFailure(operands, shape, 4, authority, 2) {
		t.Fatal("different source position was accepted")
	}
	forged := location
	forged.source = "SETBIT USER_N,0,65"
	operands[0].EvaluationSources = forged
	operands[1] = certificate("65", 65)
	operands[1].EvaluationSources = forged
	if BitConstructionFailure(operands, shape, 3, authority, 2) {
		t.Fatal("forged source was accepted")
	}
	if outcome := ReachedOrderedNumericStatement(operands, shape, 3, authority); outcome.Completion != expr.CompletionUnknown {
		t.Fatalf("forged runtime source was accepted: %+v", outcome)
	}
	operands[0].EvaluationSources = location
	operands[1] = certificate("64", 64)
	operands[1].Source = "63"
	if BitConstructionFailure(operands, shape, 3, authority, 2) {
		t.Fatal("altered operand was accepted")
	}
}
