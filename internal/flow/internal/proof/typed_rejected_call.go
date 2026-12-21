package proof

import (
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	"github.com/prepaser/eracheck/internal/flow/internal/execution"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/application"
)

func (plan *ordinaryTerminalPlan) applyBindings(verifier *runtimeFactLineageVerifier) bool {
	if verifier.proof == nil || verifier.proof.CfgAuthority == nil {
		return false
	}
	changed := false
	for i, node := range verifier.nodes {
		if proof := loadConstructionZeroProof(i, node, verifier); proof != nil {
			result := retainFailure(&plan.outcomes, i, execution.Failure(execution.Construction, 0), *proof)
			changed = plan.outcomes.cut(i, result, verifier.edges) || changed
			continue
		}
		if verifier.edges[i].Len() == 0 || len(verifier.invocations[node.Location()]) == 0 {
			continue
		}
		ir := flowcfg.CfgNodeIR(node)
		assignment, ok := ir.CachedAssignment()
		if !ok || assignment.Operator != "=" || !assignment.Value.Parsed {
			continue
		}
		for _, invocation := range verifier.invocations[node.Location()] {
			site, ok := flowcertificate.RuntimeFactCallSiteWitness(ir, node.Command(), invocation, flowcfg.CfgNodeSyntaxPolicy(node))
			if !ok {
				continue
			}
			site.Authority = verifier.proof.CfgAuthority
			site.Profile = verifier.proof.Profile
			site.BindProfile()
			if !ir.ConditionalPresence() && !ir.UncertainOperands() && verifier.effects[invocation.Target].Capability.HasGuardedCalls() {
				if guard := application.GraphicsReturnGuard(site); guard.StopsIfPresent {
					family, key, ok := runtimeResourceFact(guard.Fact)
					if ok && plan.outcomes.graphics.Add(site, verifier.resourceOriginWitness(i, family, key, guard.Fact, flowvalue.Constant(1))) {
						verifier.edges[i].Clear()
						changed = true
						break
					}
				}
			}
			if application.TypedRejectedNestedCall(site) {
				result := retainFailure(&plan.outcomes, i, execution.Rejection(execution.Construction), rejectedCall)
				changed = plan.outcomes.cut(i, result, verifier.edges) || changed
				break
			}
		}
	}
	return changed
}
