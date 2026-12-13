package proof

import (
	"testing"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
)

func graphicsCheckStates(node flowcfg.Node, state flowvalue.Env) flowcfg.States {
	return flowcfg.PropagateAbstractCFGStateTableMeasuredWithOptions([]flowcfg.Node{node}, []flowgraph.EdgeSet{{}}, state, nil, nil, flowcfg.AbstractCFGPropagationOptions{})
}

func TestSuppressGraphicsLazyRuntimeChecksUsesAuthenticatedState(t *testing.T) {
	node := cfgPrivateProofNode("GCREATE 0, 0, 1")
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	result := &WorkResult{RuntimeChecks: []model.RuntimeDiagnostic{{Statement: statement, PreconditionBuiltin: "GCREATE"}, {Statement: statement, PreconditionBuiltin: "GGETTEXTSIZE"}, {Statement: statement}}}
	suppressGraphicsLazyRuntimeChecks(result, []flowcfg.Node{node}, graphicsCheckStates(node, flowvalue.Env{"$STATE:GRAPHICS:0": flowvalue.Constant(1)}), nil)
	if !result.RuntimeChecks[0].Suppressed || result.RuntimeChecks[1].Suppressed || result.RuntimeChecks[2].Suppressed {
		t.Fatalf("site filtering = %#v", result.RuntimeChecks)
	}
}

func TestGraphicsLazyRuntimeChecksRemainForActualExecution(t *testing.T) {
	node := cfgPrivateProofNode("GCREATE 0, 0, 1")
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	result := &WorkResult{RuntimeChecks: []model.RuntimeDiagnostic{{Statement: statement, PreconditionBuiltin: "GCREATE"}}}
	suppressGraphicsLazyRuntimeChecks(result, []flowcfg.Node{node}, graphicsCheckStates(node, flowvalue.Env{"$STATE:GRAPHICS:0": flowvalue.Constant(0)}), nil)
	if result.RuntimeChecks[0].Suppressed {
		t.Fatal("diagnostic was suppressed for a graphics call that executes")
	}
}
