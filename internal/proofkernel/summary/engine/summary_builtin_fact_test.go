package engine

import (
	"testing"

	expr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestBuiltinSummaryFactRequiresDerivedKey(t *testing.T) {
	const name = "$EXISTMETH:F"
	certificate := expr.ExprCertificate{
		Nodes: []expr.ExprNode{{},
			{Kind: expr.ExprString, Provenance: expr.LiteralProvenance, Symbol: "F"},
			{Kind: expr.ExprFact, Provenance: expr.ImmutableFactProvenance, Symbol: name, Auth: "summary", Present: true, Value: Constant(1)},
			{Kind: expr.ExprCall, Provenance: expr.SummaryProvenance, Symbol: "EXISTMETH", Left: 2, Count: 1},
		},
		Args: []uint32{1}, Root: 3, Source: `EXISTMETH("F")`, UseVerifierContracts: true, Profile: value2.EngineEmueraEM,
		Facts: factMap{name: {Value: Constant(1), Auth: "summary"}, "$UNRELATED": {Value: Constant(1), Auth: "unrelated"}},
	}
	if value, ok := Verify(certificate); !ok || value != Constant(1) {
		t.Fatalf("valid query = %+v, %v", value, ok)
	}
	certificate.Nodes[2].Symbol = "$UNRELATED"
	if _, ok := Verify(certificate); ok {
		t.Fatal("unrelated authenticated fact accepted as builtin result")
	}
	certificate.Nodes[2] = expr.ExprNode{Kind: expr.ExprInteger, Provenance: expr.LiteralProvenance, Value: Constant(1)}
	if _, ok := Verify(certificate); ok {
		t.Fatal("literal expansion accepted as builtin result")
	}
}

func TestBuiltinSummaryCannotOverrideArithmetic(t *testing.T) {
	certificate := expr.ExprCertificate{
		Nodes: []expr.ExprNode{{},
			{Kind: expr.ExprInteger, Provenance: expr.LiteralProvenance, Value: Constant(-2)},
			{Kind: expr.ExprInteger, Provenance: expr.LiteralProvenance, Value: Constant(9)},
			{Kind: expr.ExprCall, Provenance: expr.SummaryProvenance, Symbol: "ABS", Left: 2, Count: 1},
		},
		Args: []uint32{1}, Root: 3, Source: "ABS(-2)", UseVerifierContracts: true,
	}
	if _, ok := Verify(certificate); ok {
		t.Fatal("summary expansion replaced builtin arithmetic")
	}
}
