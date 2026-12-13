package application

import (
	"testing"

	pkvalueowner "github.com/prepaser/eracheck/internal/proofkernel/value"

	expr "github.com/prepaser/eracheck/internal/proofkernel/expr"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	engine "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func TestSummaryApplicationRejectsAliasedRefFact(t *testing.T) {
	function := engine.SummaryFunction{
		Name: "F", Header: "@F(USER_INPUT)", Parameters: []string{"USER_INPUT"}, RefParameters: []bool{true},
		Declarations: []string{"#DIM REF USER_INPUT, 0"}, CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF USER_INPUT:0"}}},
		ClaimExpression: "USER_INPUT:0", ClaimDependencies: []uint64{1}, ClaimPure: true, ClaimMayReturn: true, ReturnDirective: "#FUNCTION",
	}
	bundle := applicationCapability(t, function)
	witness := SummaryActualWitness{
		Expression: "F(USER_INPUT)",
		Site:       CallSiteWitness{Source: "CALL F(USER_INPUT)", Command: "CALL", Target: "F", Actuals: []CallSiteActual{{Kind: CallSiteActualName, Name: "USER_INPUT"}}},
		Declarations: map[int]proofsource.ArrayDeclarationWitness{0: {
			Source: "#DIM USER_INPUT, 3", File: "MAIN.ERB", Line: 1, Name: "USER_INPUT", Dimension: 1, Size: 3,
			Digest: engine.LineageSourceDigest("#DIM USER_INPUT, 3"),
		}},
		Facts: map[string]expr.Fact{"$ARRAY:USER_INPUT:0": {Value: pkvalueowner.Constant(7), Auth: "input:0"}},
	}
	certificate := expr.ExprCertificate{
		Nodes: []expr.ExprNode{{}, {Kind: expr.ExprFact, Provenance: expr.MutableFactProvenance, Symbol: "USER_INPUT"}, {Kind: expr.ExprCall, Provenance: expr.SummaryProvenance, Symbol: "F", Count: 1}},
		Args:  []uint32{1}, Root: 2, Source: "F(USER_INPUT)", Facts: factMap{"$ARRAY:USER_INPUT:0": {Value: pkvalueowner.Constant(7), Auth: "input:0"}}, Summaries: summaryApplicationFacts{"F": bundle},
	}
	bindSummaryApplication(t, &certificate, 2, witness)
	bindTestEvaluation(t, &certificate, "RETURNF F(USER_INPUT)")
	if value, ok := expr.Verify(certificate); !ok || value != pkvalueowner.Constant(7) {
		t.Fatalf("valid REF baseline = %v/%v", value, ok)
	}
	certificate.Facts = factMap{"$ARRAY:OTHER:0": {Value: pkvalueowner.Constant(7), Auth: "input:0"}}
	if _, ok := expr.Verify(certificate); ok {
		t.Fatal("aliased REF array fact was accepted")
	}
}
