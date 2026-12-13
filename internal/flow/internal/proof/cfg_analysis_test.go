package proof

import (
	"testing"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func cfgPrivateAnalyzeFunction(nodes []flowcfg.Node, functionName string) cfgAnalysis {
	return analyzeFunctionCFGWithOwnership(append([]flowcfg.Node(nil), nodes...), functionName, nil, nil, false, nil, nil)
}

func TestCFGAnalysisAndReportingAreSeparate(t *testing.T) {
	nodes := []flowcfg.Node{
		cfgPrivateProofNodeAt(flowir.Location{File: "test.erb", Line: 1}, "RETURN"),
		cfgPrivateProofNodeAt(flowir.Location{File: "test.erb", Line: 2}, "PRINTL"),
	}
	analysis := cfgPrivateAnalyzeFunction(nodes, "TEST")
	if len(analysis.reachable) != 3 || !analysis.reachable[0] || analysis.reachable[1] {
		t.Fatalf("reachable = %v", analysis.reachable)
	}

	var result WorkResult
	reportFunctionCFG(cfgReportConfig{result: &result, analysis: analysis})
	if len(result.Diagnostics) != 1 ||
		result.Diagnostics[0].Code != "ERA200" ||
		result.Diagnostics[0].Line != 2 {
		t.Fatalf("diagnostics = %#v", result.Diagnostics)
	}
}

func TestCFGOwnershipAvoidsNodeCopy(t *testing.T) {
	nodes := make([]flowcfg.Node, 1, 2)
	nodes[0] = cfgPrivateProofNode("RETURN")
	owned := analyzeFunctionCFGWithOwnership(nodes, "TEST", nil, nil, false, nil, nil)
	if len(owned.nodes) != 2 || &owned.nodes[0] != &nodes[0] {
		t.Fatal("owned CFG did not reuse the caller's backing storage")
	}

	nodes = nodes[:1]
	copied := cfgPrivateAnalyzeFunction(nodes, "TEST")
	if len(copied.nodes) != 2 || &copied.nodes[0] == &nodes[0] {
		t.Fatal("compatibility CFG unexpectedly took caller ownership")
	}
}
