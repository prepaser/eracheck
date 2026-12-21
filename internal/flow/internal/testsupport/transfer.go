package testsupport

import (
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowexecution "github.com/prepaser/eracheck/internal/flow/internal/execution"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TransferAbstractIR(ir flowir.Statement, in flowvalue.Env, effects map[string]flowcall.Summary, invocations []flowcall.SummaryInvocation, callNames []string, cached, owned bool, authority *flowcall.Lookup, policies ...pkpolicy.NamePolicy) flowvalue.Env {
	var policy pkpolicy.NamePolicy
	if len(policies) != 0 {
		policy = policies[0]
	}
	transfer := floweval.StateTransfer{Plan: flowexecution.Compile(ir), Statement: ir, Effects: effects, Invocations: invocations, CallNames: callNames, Cached: cached}
	out, _ := transfer.ApplyMap(in, owned, policy, authority)
	return out
}
