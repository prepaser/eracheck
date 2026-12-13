package engine

import (
	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	summaryauth "github.com/prepaser/eracheck/internal/proofkernel/summary/internal/authorization"

	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	value "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func NewCFGAuthority(context *graph.Context, summaries map[string]SummaryCallCapability, profiles ...value.EngineProfile) *graph.CFGAuthority {
	return NewCFGAuthorityWithSyntax(context, summaries, defaultSyntaxPolicy(), profiles...)
}

func NewCFGAuthorityWithSyntax(context *graph.Context, summaries map[string]SummaryCallCapability, syntax policy2.SyntaxPolicy, profiles ...value.EngineProfile) *graph.CFGAuthority {
	profile := value.EngineCommon
	if len(profiles) != 0 {
		profile = profiles[0]
	}
	base := graph.NewCFGAuthority(context, syntax, profile)
	if !base.Valid() || len(summaries) == 0 {
		return base
	}
	catalog := context.SourceCatalog()
	if catalog == nil {
		return graph.NewCFGAuthority(nil, syntax, profile)
	}
	inspection, ok := catalog.BeginInspection()
	if !ok {
		return graph.NewCFGAuthority(nil, syntax, profile)
	}
	policy := catalog.Policy()
	bound := make(map[string]SummaryCallCapability, len(summaries))
	duplicate := make(map[string]bool)
	for raw, bundle := range summaries {
		name, ok := policy.Normalize(policy2.NameFunctions, raw)
		if !ok {
			continue
		}
		if _, exists := bound[name]; exists {
			duplicate[name] = true
		}
		bound[name] = bundle
	}
	bindings := make(map[string]graph.SummaryBinding, len(bound))
	for name, bundle := range bound {
		bindings[name] = bundle
	}
	proofs := make(map[string]evidence.SummaryCallProof, len(bound))
	authorizations := make(map[string]summaryauth.CFGCallAuthorization, len(bound))
	dependencyValid := make(map[*SummaryCapability]bool)
	dependencyChecked := make(map[*SummaryCapability]bool)
	batchChecked := make(map[summaryBatchDependencyKey]uint8)
	for name, bundle := range bound {
		available, known := base.Resolve(policy2.NameFunctions, name)
		if !known || !available || duplicate[name] || !bundle.validRevision() || bundle.Capability.Profile() != profile {
			continue
		}
		snapshot, found := inspection.Cached(name)
		if !found {
			continue
		}
		function := summaryFunctionFromInspection(snapshot)
		function.NamePolicy = policy
		function.SyntaxPolicy = syntax
		function.Profile = profile
		function.Context = context
		function.CFG.NamePolicy = policy
		function.CFG.SyntaxPolicy = syntax
		function.CFG.Profile = profile
		function.CFG.Authority = base
		function.Debug = bundle.Debug
		sourceValid := bundle.Capability.ValidForSource(function)
		if !sourceValid {
			function.Context = nil
			function.CFG.Authority = nil
			sourceValid = bundle.Capability.ValidForSource(function)
		}
		if function.Name == "" || !sourceValid || !summaryCapabilityDependenciesMatchCatalogWithBatchCache(bundle.Capability, context, inspection, policy, syntax, profile, dependencyValid, dependencyChecked, batchChecked) || bundle.Capability.policyRevision != policy.Revision() || bundle.Capability.name != name || bundle.Capability.fields&SummaryMayReturn == 0 {
			continue
		}
		proof := bundle.CallProof()
		authorization, ok := summaryauth.IssueCFGCallAuthorization(proof, catalog.Digest(), catalog.SourceRevision())
		if !ok {
			continue
		}
		proofs[name], authorizations[name] = proof, authorization
	}
	if !inspection.Valid() || !base.Valid() {
		return graph.NewCFGAuthority(nil, syntax, profile)
	}
	bindingAuthorization := summaryauth.IssueCFGBindingsAuthorization(graph.SummaryBindingsDigest(base, bindings))
	return graph.BindCalls(base, proofs, authorizations, bindings, bindingAuthorization)
}
