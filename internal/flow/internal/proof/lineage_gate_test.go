package proof

import (
	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestNamedRangeLineageGateSuppressesUncertifiedBounds(t *testing.T) {
	arena := flowir.NewExprArena()
	id, ok := flowir.ParseExprInto(arena, `VARSETEX("NUMBERS", 0, 0, START, END)`)
	if !ok {
		t.Fatal("failed to parse VARSETEX")
	}
	state := mapStateView{values: abstractEnv{
		"START":                               flowvalue.WithAbstractDependency(constant(-1), flowvalue.AbstractCallProof, "START"),
		"END":                                 flowvalue.WithAbstractDependency(constant(2), flowvalue.AbstractCallProof, "END"),
		flowvalue.AbstractEmueraEMProfileFact: constant(1),
	}}
	metrics := &flowreport.Metrics{}
	authority := flowcertificate.NewRuntimeProofContextWithPolicy(model.IRReader{}, nil, model.SemanticResult{Globals: []model.GlobalSymbol{{
		Name: "NUMBERS", Dimensions: []int{4}, Known: true, Count: 1,
		Evidence: []model.DeclarationEvidence{{At: model.Location{File: "MAIN.ERH", Line: 1}, Source: "#DIM NUMBERS,4"}},
	}}}, model.LoaderFacts{}, pkpolicy.NamePolicy{})
	catalog := testDeclarationSourceCatalog("#DIM NUMBERS,4", pkpolicy.NamePolicy{})
	authority.Context = graph.NewContext(catalog)
	authority.BindSourceCatalogArrayAuthorities(catalog)
	context := namedRangeCheckContext{
		result: &WorkResult{Metrics: metrics, Audit: &Era200AuditCollector{}, SummaryRuntimeProof: authority}, arena: arena, call: arena.NodeAt(id),
		evaluation: flowir.ExprRef{Arena: arena, ID: id}, evaluationSource: flowir.ExpressionSourceID(arena, id),
		state: state, dimensions: map[string][]int{"NUMBERS": {4}},
		origin: func(flowir.ExprRef) bool { return false },
	}
	checkAbstractNamedVarSetRangeID(context)
	if len(context.result.Diagnostics) != 0 {
		t.Fatalf("uncertified range emitted diagnostics: %#v", context.result.Diagnostics)
	}
	claims := metrics.ProofClaims[flowreport.ProofNamedRangeFailure]
	if claims.SemanticCandidates != 1 || claims.PreSuppressed[flowreport.ProofPreClaimLineage] != 1 || !claims.SemanticReconciled() {
		t.Fatalf("uncertified range metrics: %+v", claims)
	}

	context.origin = func(flowir.ExprRef) bool { return true }
	checkAbstractNamedVarSetRangeID(context)
	if len(context.result.Diagnostics) != 1 || context.result.Diagnostics[0].Code != "ERA178" {
		t.Fatalf("certified range diagnostics: %#v claims=%+v", context.result.Diagnostics, metrics.ProofClaims[flowreport.ProofNamedRangeFailure])
	}
	claims = metrics.ProofClaims[flowreport.ProofNamedRangeFailure]
	if claims.SemanticCandidates != 2 || claims.SemanticSubmitted != 1 || !claims.SemanticReconciled() {
		t.Fatalf("combined range metrics: %+v", claims)
	}
}
