package expr

import "testing"

func TestExpressionFailureReportsFirstFailingBoundary(t *testing.T) {
	for _, test := range []struct {
		name, stage string
		certificate ExprCertificate
	}{
		{"root", "certificate", ExprCertificate{}},
		{"source", "source", ExprCertificate{Nodes: []ExprNode{{}, {Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)}}, Root: 1, Source: "2"}},
		{"fact", "lineage", ExprCertificate{Nodes: []ExprNode{{}, {Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "X", Present: true, Value: Constant(1)}}, Root: 1, Facts: factMap{"X": {Value: Constant(2)}}}},
		{"summary", "application", ExprCertificate{Nodes: []ExprNode{{}, {Kind: ExprCall, Provenance: SummaryProvenance, Symbol: "F"}}, Root: 1}},
		{"builtin", "contract", ExprCertificate{Nodes: []ExprNode{{}, {Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "ABS"}}, Root: 1, UseVerifierContracts: true}},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, valid, failure := VerifyWithFailure(test.certificate)
			if valid || failure.Stage != test.stage || failure.Reason == "" {
				t.Fatalf("valid=%v, failure=%+v", valid, failure)
			}
		})
	}
}
