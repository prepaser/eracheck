package proof

import (
	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	gate2 "github.com/prepaser/eracheck/internal/proofkernel/summary/gate"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func parameterizedGateFixture(t *testing.T) gate2.ParameterizedReturnGate {
	t.Helper()
	verification := pksummary.VerifySummaryClaims([]pksummary.SummaryFunction{{
		Name: "CHECK", DefinitionIdentity: "main.erb:1", Header: "@CHECK(ARG = 100)", ReturnDirective: "#FUNCTION",
		RequestCapability: true, RequestParameterizedGate: true,
		Parameters: []string{"ARG"}, RefParameters: []bool{false}, ParameterDefaults: []string{"100"}, ParameterOptional: []bool{true},
		CFG:          graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF ARG ? ARG # 0"}}},
		ClaimEffects: pksummary.SummaryEffectEngine, ClaimMayReturn: true, ClaimExpression: "ARG?ARG#0", ClaimDependencies: []uint64{1}, ClaimPure: true,
	}}, nil)["CHECK"]
	gate := verification.ParameterizedReturn
	if gate.Name() != "CHECK" {
		t.Fatal("parameterized gate fixture was not certified")
	}
	return gate
}

func parameterizedGatePreflightFixture(t *testing.T, lines ...string) parameterizedGatePreflight {
	t.Helper()
	nodes := make([]flowcfg.Node, len(lines))
	for index, line := range lines {
		nodes[index] = cfgPrivateProofNodeAt(flowir.Location{File: "test.erb", Line: index + 1}, line)
	}
	analysis := cfgPrivateAnalyzeFunction(nodes, "MAIN")
	return collectParameterizedGatePreflight(analysis.nodes, analysis.reachable, map[string]gate2.ParameterizedReturnGate{"CHECK": parameterizedGateFixture(t)})
}

func TestParameterizedGateUnitEvaluatesLiteralZero(t *testing.T) {
	gate := parameterizedGateFixture(t)
	if value, ok := gate.EvaluateLiteralZero(); !ok || value != 0 {
		t.Fatalf("literal-zero evaluation = %d/%v", value, ok)
	}
	evidence := gate.Evidence()
	if evidence.Target != "CHECK" || evidence.DefinitionIdentity == "" || len(evidence.DefinitionSHA256) != 64 {
		t.Fatalf("gate evidence = %#v", evidence)
	}
}

func TestParameterizedGateCatalogKeepsCertifiedSummaries(t *testing.T) {
	gate := parameterizedGateFixture(t)
	summaries := map[string]flowcall.Summary{
		"CHECK": {Certified: flowcall.SummaryCertifiedParameterizedGate, ParameterizedGate: gate},
		"STOP":  {},
	}
	catalog := CertifiedParameterizedGateCatalog(summaries)
	if got := catalog["CHECK"]; got.Name() != "CHECK" {
		t.Fatalf("certified parameterized catalog lost CHECK: %#v", catalog)
	}
	if got := catalog["STOP"]; got.Name() != "" {
		t.Fatalf("uncertified summary entered gate catalog: %#v", catalog)
	}
}

func TestParameterizedGatePreflightTracksNestedRegion(t *testing.T) {
	preflight := parameterizedGatePreflightFixture(t, "IF CHECK(0)", "IF CHECK(0)", "PRINTL inner", "ENDIF", "PRINTL outer", "ENDIF")
	if len(preflight.outer) != 2 || len(preflight.nestedRegions) != 2 || len(preflight.direct) != 0 || len(preflight.nestedConditions) != 0 {
		t.Fatalf("nested gate preflight = %+v", preflight)
	}
}
