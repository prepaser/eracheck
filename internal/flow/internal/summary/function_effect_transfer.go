package summary

func (s *functionSummarySCCSolver) MergePlanEffects(
	owner string,
	plan functionSemanticPlan,
) summaryChangeMask {
	var changed summaryChangeMask
	current := s.summaries[owner]
	unsafe := s.candidates[owner].unsafe || plan.returnPlan.DirectUnsafe
	for _, callee := range plan.returnPlan.BindingCalls {
		if _, defined := s.summaries[callee]; !defined {
			unsafe = true
		}
	}
	for _, callee := range plan.returnPlan.ExecutionCalls {
		if summary, ok := s.summaries[callee]; ok && summary.ReturnUnsafe {
			unsafe = true
		}
	}
	if unsafe && !current.ReturnUnsafe {
		current.ReturnUnsafe = true
		s.candidates[owner].unsafe = true
		changed |= summaryReturnChanged | summaryPurityChanged
	}
	if plan.effectInvocationIndexes == nil && len(s.graph[owner]) != 0 {
		prepareSummaryEffectInvocationIndexes(&plan, s.graph[owner])
	}
	for _, index := range plan.effectInvocationIndexes {
		invocation := s.graph[owner][index]
		if !s.effectCache.NeedsMerge(owner, index, invocation.Target) {
			if s.metrics != nil {
				s.metrics.SummaryEffectMergeSkips++
			}
			continue
		}
		if s.metrics != nil {
			s.metrics.SummaryEffectMerges++
		}
		callee := s.summaries[invocation.Target]
		if mergeInvocationEffects(
			&current, callee, invocation, s.contexts[owner], s.globals,
		) {
			changed |= summaryEffectsChanged
		}
	}
	if changed&summaryEffectsChanged != 0 {
		s.effectCache.Bump(owner)
	}
	s.summaries[owner] = current
	return changed
}
