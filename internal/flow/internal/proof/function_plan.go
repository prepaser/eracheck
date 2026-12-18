package proof

import (
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	"github.com/prepaser/eracheck/internal/model"
)

func AuthenticatedSummaryFormSeed(node flowcfg.Node, invocation flowcall.SummaryInvocation) *flowcall.FormTargetSeed {
	seed := invocation.FormSeed
	if seed == nil || seed.Proof == nil {
		return nil
	}
	ir := flowcfg.CfgNodeIR(node)
	operation, _ := flowir.FormOperationForCommand(node.Command())
	if operation == model.FormOperationNone || operation != seed.Operation {
		return nil
	}
	if seed.Statement == 0 && seed.TargetID == 0 {
		return seed
	}
	id, target, _, _, ok := ir.CachedFormTargetIdentity()
	if !ok || seed.Statement != model.StatementID(ir.Index()) || seed.TargetID != id ||
		!target.Complete || target.Ambiguous || target.Structured || target.Operation != seed.Operation ||
		target.Optional != invocation.Optional {
		return nil
	}
	return seed
}
