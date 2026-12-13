package proof

import (
	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	gate2 "github.com/prepaser/eracheck/internal/proofkernel/summary/gate"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func TestParameterizedGatePreflightSkipsProofWithoutCandidate(t *testing.T) {
	verified := pksummary.VerifySummaryClaims([]pksummary.SummaryFunction{{
		Name: "CHECK", DefinitionIdentity: "main.erb:1", Header: "@CHECK(ARG = 100)", ReturnDirective: "#FUNCTION",
		RequestCapability: true, RequestParameterizedGate: true,
		Parameters: []string{"ARG"}, RefParameters: []bool{false}, ParameterDefaults: []string{"100"}, ParameterOptional: []bool{true},
		CFG:          graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF ARG ? ARG # 0"}}},
		ClaimEffects: pksummary.SummaryEffectEngine, ClaimMayReturn: true, ClaimExpression: "ARG?ARG#0", ClaimDependencies: []uint64{1}, ClaimPure: true,
	}}, nil)["CHECK"]
	gate := verified.ParameterizedReturn
	if _, ok := gate.EvaluateLiteralZero(); !ok {
		t.Fatal("test gate was not certified")
	}
	nodes := []flowcfg.Node{
		cfgPrivateProofNodeAt(flowir.Location{File: "test.erb", Line: 1}, "IF CHECK(1)"),
		cfgPrivateProofNodeAt(flowir.Location{File: "test.erb", Line: 2}, "PRINTL live"),
		cfgPrivateProofNodeAt(flowir.Location{File: "test.erb", Line: 3}, "ENDIF"),
	}
	analysis := cfgPrivateAnalyzeFunction(nodes, "MAIN")
	gates := map[string]gate2.ParameterizedReturnGate{"CHECK": gate}
	preflight := collectParameterizedGatePreflight(analysis.nodes, analysis.reachable, gates)
	if preflight.HasCandidates() {
		t.Fatalf("unexpected candidates: %+v", preflight)
	}
	proofNeeded := len(collectUnreachableRegions(analysis.nodes, analysis.reachable)) > 0 || preflight.HasCandidates()
	built := 0
	_, _, _ = prepareReportCFGProof(analysis, nil, nil, nil, proofNeeded, func(ProofCFGCertificate, bool) graph.CFGCertificate {
		built++
		return graph.CFGCertificate{}
	})
	if built != 0 {
		t.Fatalf("proof certificates built = %d", built)
	}
}
