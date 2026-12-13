package proof

import (
	"testing"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
)

func TestSuppressGraphicsLazyRuntimeChecksRejectsEntryStateAfterEarlyRelease(t *testing.T) {
	node := cfgPrivateProofNode(`GSETFONT GDISPOSE(0) * 0, "Arial"`)
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	result := &WorkResult{RuntimeChecks: []model.RuntimeDiagnostic{{Statement: statement, PreconditionBuiltin: "GSETFONT"}}}
	suppressGraphicsLazyRuntimeChecksWithEffects(result, []flowcfg.Node{node}, graphicsCheckStates(node, flowvalue.Env{"$STATE:GRAPHICS:0": flowvalue.Constant(1)}), nil, nil, "")
	if !result.RuntimeChecks[0].Suppressed {
		t.Fatal("entry-state graphics proof retained a diagnostic after an earlier release")
	}
}
