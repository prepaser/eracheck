package summary

import (
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func summaryDeadCallLocationsForOwners(plans *functionSummaryPlanConfig, owners map[string]bool) (map[flowir.Location]bool, map[flowir.Location]map[string]bool) {
	dead := map[flowir.Location]bool{}
	deadExpressions := map[flowir.Location]map[string]bool{}
	if plans == nil {
		return dead, deadExpressions
	}
	if plans.deadCalls == nil {
		plans.deadCalls = map[flowir.Location]bool{}
	}
	if plans.deadExpressionTargets == nil {
		plans.deadExpressionTargets = map[flowir.Location]map[string]bool{}
	}
	if plans.deadCallOwners == nil {
		plans.deadCallOwners = map[string]bool{}
	}
	userFunctions := make(map[string]bool, len(plans.functions))
	for name := range plans.functions {
		userFunctions[flowir.StateName(plans.namePolicy, pkpolicy.NameFunctions, name)] = true
	}
	for owner := range owners {
		owner = flowir.StateName(plans.namePolicy, pkpolicy.NameFunctions, owner)
		if plans.deadCallOwners[owner] {
			continue
		}
		plans.deadCallOwners[owner] = true
		body, ok := plans.bodies[owner]
		if !ok {
			continue
		}
		cfg := flowcfg.BuildFunctionSemanticCFGIn(body, nil, nil, "", false, nil)
		live := flowgraph.ReachableCFGNodes(cfg.NeutralEdges)
		for index, node := range cfg.Nodes {
			if !live[index] {
				plans.deadCalls[node.Location()] = true
			}
			line := flowcfg.CfgNodeIR(node)
			callLive, callDead, parsed := floweval.SummaryStatementCallPaths(line, userFunctions)
			if parsed {
				for target := range callDead {
					if !callLive[target] {
						if plans.deadExpressionTargets[node.Location()] == nil {
							plans.deadExpressionTargets[node.Location()] = map[string]bool{}
						}
						plans.deadExpressionTargets[node.Location()][target] = true
					}
				}
			}
		}
	}
	for at := range plans.deadCalls {
		dead[at] = true
	}
	for at, targets := range plans.deadExpressionTargets {
		deadExpressions[at] = targets
	}
	return dead, deadExpressions
}

func (p functionSemanticPlan) NodeInvocationsAt(index int, node flowcall.SummaryControlFlowNode, invocations map[flowir.Location][]flowcall.SummaryInvocation) []flowcall.SummaryInvocation {
	if index >= 0 && p.invocationViews != nil {
		return p.invocationViews[index].node
	}
	return floweval.SummaryNodeInvocations(node, p.source, invocations)
}
