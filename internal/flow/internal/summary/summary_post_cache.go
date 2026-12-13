package summary

import (
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

type summaryPostCacheEntry struct {
	generation uint64
	cache      summaryPostCache
}

const summaryPostCacheMinNodes = 32

func (e *summaryPostCacheEntry) ForGeneration(generation uint64) *summaryPostCache {
	if e.generation != generation {
		e.generation, e.cache = generation, summaryPostCache{}
	}
	return &e.cache
}

func (s *functionSummarySCCSolver) PreparePostCaches(component []string, plans map[string]functionSemanticPlan) {
	if s.postCacheDisabled {
		if s.metrics != nil {
			s.metrics.SummaryPostCacheExcludedDisabled += uint64(len(component))
		}
		return
	}
	for _, owner := range component {
		plan := plans[owner]
		if len(plan.flow.Nodes) < summaryPostCacheMinNodes {
			if s.metrics != nil {
				s.metrics.SummaryPostCacheExcludedSmall++
			}
			continue
		}
		if len(s.graph[owner]) != 0 {
			if s.metrics != nil {
				s.metrics.SummaryPostCacheExcludedGraph++
			}
			continue
		}
		if len(plan.returnPlan.AllCalls) != 0 {
			if s.metrics != nil {
				s.metrics.SummaryPostCacheExcludedReturnCalls++
			}
			continue
		}
		if !callFreeSummaryPlan(plan, s.invocations) {
			if s.metrics != nil {
				s.metrics.SummaryPostCacheExcludedCallFree++
			}
			continue
		}
		if s.postCaches == nil {
			s.postCaches = map[string]*summaryPostCacheEntry{}
		}
		s.postCaches[owner] = &summaryPostCacheEntry{}
		if s.metrics != nil {
			s.metrics.SummaryPostCacheEligible++
		}
	}
}

func callFreeSummaryPlan(plan functionSemanticPlan, invocations map[flowir.Location][]flowcall.SummaryInvocation) bool {
	for _, node := range plan.flow.Nodes {
		if node.Source < 0 || int(node.Source) >= plan.source.LineCount() {
			continue
		}
		ir := plan.source.Line(int(node.Source))
		if len(invocations[ir.Location()]) != 0 || len(ir.CachedCallNames()) != 0 || flowir.IsStaticCall(ir.Statement().Command) || flowir.IsFormCall(ir.Statement().Command) {
			return false
		}
		if _, _, _, _, form := ir.CachedFormTargetIdentity(); form {
			return false
		}
	}
	return true
}
