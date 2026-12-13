package summary

import (
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

type functionSummaryPlanConfig struct {
	functions             map[string]flowir.Function
	bodies                map[string]flowir.Body
	engine                string
	Debug                 bool `json:"-"`
	returns               map[string]flowcall.FunctionReturnPlan
	direct                map[string]flowcall.Summary
	deadTails             map[string]flowir.Location
	deadCalls             map[flowir.Location]bool
	deadExpressionTargets map[flowir.Location]map[string]bool
	deadCallOwners        map[string]bool
	namePolicy            pkpolicy.NamePolicy
}

func NewFunctionSummaryPlanConfig(
	bodies map[string]flowir.Body,
	functions map[string]flowir.Function,
	engine string,
	policies ...pkpolicy.NamePolicy,
) *functionSummaryPlanConfig {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	plans := &functionSummaryPlanConfig{
		functions: functions, bodies: bodies, engine: engine,
		returns: map[string]flowcall.FunctionReturnPlan{}, direct: map[string]flowcall.Summary{},
		deadTails: floweval.StraightReturnTails(bodies, policy), namePolicy: policy,
	}
	return plans
}
