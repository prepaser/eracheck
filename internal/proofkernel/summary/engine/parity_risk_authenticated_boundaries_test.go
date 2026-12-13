package engine

import (
	expr "github.com/prepaser/eracheck/internal/proofkernel/expr"

	"testing"
)

func TestExpressionReplayRejectsNestedFactAndSourceMutation(t *testing.T) {
	facts := factMap{"VALUE": {Value: Constant(2), Auth: "value"}}
	certificate := expr.ExprCertificate{
		Nodes: []expr.ExprNode{{},
			{Kind: expr.ExprFact, Provenance: expr.MutableFactProvenance, Symbol: "VALUE", Value: Constant(2), Auth: "value", Present: true},
			{Kind: expr.ExprInteger, Provenance: expr.LiteralProvenance, Value: Constant(1)},
			{Kind: expr.ExprBinary, Symbol: "+", Left: 1, Right: 2},
		},
		Root: 3, Source: "VALUE + 1", Facts: facts,
	}
	if value, ok := Verify(certificate); !ok || value != Constant(3) {
		t.Fatalf("nested source-bound expression = %#v/%v", value, ok)
	}
	certificate.Nodes[1].Value = Constant(9)
	if _, ok := Verify(certificate); ok {
		t.Fatal("mutated nested fact was accepted")
	}
	certificate.Nodes[1].Value = Constant(2)
	certificate.Source = "VALUE + 2"
	if _, ok := Verify(certificate); ok {
		t.Fatal("mutated source expression was accepted")
	}
}

func TestSummaryDependenciesRejectUnknownDynamicIndex(t *testing.T) {
	function := SummaryFunction{
		Name: "F", Header: "@F(ARG)", Parameters: []string{"ARG"}, RefParameters: []bool{false},
		CFG: proofCFG("RETURNF ARG"), ClaimEffects: summaryEffectEngine, ClaimMayReturn: true,
		ClaimExpression: "ARG", ClaimDependencies: []uint64{1}, ClaimPure: true, RequestCapability: true,
	}
	capability := VerifySummaryClaims([]SummaryFunction{function}, nil)["F"].Capability
	if capability == nil || !capability.Valid() {
		t.Fatal("summary fixture capability was not issued")
	}
	if _, ok := SummaryCallDependencies("IF F(TABLE:INDEX) == 0", capability, capability.SourceRevision()); ok {
		t.Fatal("dynamic summary array index was certified")
	}
}
