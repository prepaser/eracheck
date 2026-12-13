package eval

import (
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func InvocationForExactCall(current flowcall.Call, effects map[string]flowcall.Summary, policies ...pkpolicy.NamePolicy) flowcall.SummaryInvocation {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	target := flowir.FunctionReferenceName(policy, current.Target)
	if _, ok := effects[target]; !ok {
		target = ""
	}
	return flowcall.InvocationForCall(current, target, policy)
}
