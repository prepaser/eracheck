package claims

import "testing"

func riskNamedSetterRangeCertificate(source, declaration string, end int) ExprCertificate {
	return ExprCertificate{
		Nodes: []ExprNode{{},
			{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "N"},
			{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)},
			{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)},
			{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)},
			{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(end)},
			{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "VARSETEX", First: 0, Count: 5},
		}, Args: []uint32{1, 2, 3, 4, 5}, Root: 6, Source: source,
		EvaluationSources:    namedSetterSources{source: source, declaration: namedSetterDeclaration(declaration, "N", 4)},
		UseVerifierContracts: true, Profile: EngineEmueraEM,
	}
}

func TestRiskCoverageNamedSetterRangeFailureRequiresExactDeclarationAndBounds(t *testing.T) {
	valid := riskNamedSetterRangeCertificate(`VARSETEX("N", 0, 0, 0, 5)`, "#DIM N,4", 5)
	if !CertifiesNamedSetterRangeFailure(valid, 4) {
		t.Fatal("out-of-range named setter was not certified")
	}
	for _, test := range []struct {
		name, source, declaration string
		end                       int
		want                      bool
	}{
		{name: "in range", source: `VARSETEX("N", 0, 0, 0, 4)`, declaration: "#DIM N,4", end: 4},
		{name: "wrong declaration", source: `VARSETEX("N", 0, 0, 0, 5)`, declaration: "#DIM OTHER,4", end: 5},
		{name: "mutated source", source: `VARSETEX("OTHER", 0, 0, 0, 5)`, declaration: "#DIM N,4", end: 5},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate := riskNamedSetterRangeCertificate(test.source, test.declaration, test.end)
			if got := CertifiesNamedSetterRangeFailure(candidate, 4); got != test.want {
				t.Fatalf("named setter certification = %v, want %v", got, test.want)
			}
		})
	}
}
