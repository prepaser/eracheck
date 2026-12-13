package proof

import (
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"strings"

	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func (v runtimeFactLineageVerifier) IncomingCertifiedSummaryDependencies(
	at int,
	expression flowir.ExprRef,
	dependencies string,
	state flowstate.Reader,
) (map[string]bool, bool) {
	bindings, ok := floweval.CertifiedSummaryCallBindingsWithState(expression, v.effects, state)
	if !ok {
		return nil, false
	}
	if v.proof == nil || at < 0 || at >= len(v.nodes) {
		return nil, false
	}
	branchDependencies := map[string]bool{}
	filteredDependencies := make([]string, 0)
	for _, dependency := range strings.Split(dependencies, "\x1f") {
		if strings.HasPrefix(dependency, flowvalue.BranchFunctionDependencyPrefix) {
			name := flowir.Key(strings.TrimPrefix(dependency, flowvalue.BranchFunctionDependencyPrefix))
			if name == "" || !floweval.CertifiedBranchReturnDependency(expression, name, state) {
				return nil, false
			}
			branchDependencies[dependency] = true
			continue
		}
		filteredDependencies = append(filteredDependencies, dependency)
	}
	independent := map[string]bool{}
	for _, dependency := range strings.Split(dependencies, "\x1f") {
		if !strings.HasPrefix(dependency, flowvalue.FunctionDependencyPrefix) {
			continue
		}
		name := flowir.Key(strings.TrimPrefix(dependency, flowvalue.FunctionDependencyPrefix))
		summary := v.effects[name]
		if !summary.Capability.CertifiesAnyFormalDependency() {
			continue
		}
		targets := floweval.SummaryExpressionCallTargets(expression)
		capabilities := make(map[string]pksummary.SummaryCallCapability, len(targets))
		for target := range targets {
			candidate, exists := v.effects[target]
			if !exists {
				continue
			}
			if candidate.Capability != nil && candidate.SourceRevision.Valid() && candidate.Capability.ValidForRevision(candidate.SourceRevision) {
				capabilities[target] = pksummary.SummaryCallCapability{Capability: candidate.Capability, Revision: candidate.SourceRevision, Debug: candidate.Capability.Debug()}
			}
		}
		facts, valid := pksummary.SummaryCallDependenciesWithCapabilityRevisions(v.proof.Source(flowcfg.CfgNodeIR(v.nodes[at])), summary.Capability, summary.SourceRevision, capabilities)
		if !valid {
			return nil, false
		}
		for _, fact := range facts {
			resolved, ok := flowcertificate.ResolveSummarySourceFact(fact, state)
			if !ok {
				return nil, false
			}
			independent[resolved] = true
		}
	}
	if len(independent) != len(bindings) {
		return nil, false
	}
	for fact := range bindings {
		if !independent[fact] {
			return nil, false
		}
	}
	pending, ok := floweval.IncomingCertifiedSummaryDependenciesBound(strings.Join(filteredDependencies, "\x1f"), state, v.effects, bindings)
	if !ok {
		return nil, false
	}
	for dependency := range branchDependencies {
		pending[dependency] = true
	}
	for fact := range independent {
		pending[fact] = true
	}
	return pending, true
}
