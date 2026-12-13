package summary

import (
	"time"

	summary2 "github.com/prepaser/eracheck/internal/proofkernel/summary"

	source "github.com/prepaser/eracheck/internal/proofkernel/source"

	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func (s *functionSummarySCCSolver) BeginSummaryBuild() func() {
	finish := s.stageTimer.Begin("summary-build")
	if s.metrics == nil || !s.metrics.SummaryCostTiming {
		return finish
	}
	started := time.Now()
	return func() {
		s.metrics.SummaryCost.Phases.Build += uint64(time.Since(started))
		finish()
	}
}

func (s *functionSummarySCCSolver) VerifySummaryClaims(
	functions []pksummary.SummaryFunction,
	external map[string]*pksummary.SummaryCapability,
) (map[string]pksummary.SummaryVerification, map[string]source.Revision, bool) {
	if s.metrics == nil || !s.metrics.SummaryCostTiming {
		return summary2.VerifySummaryClaimsWithRevisionsMeasured(functions, external, nil)
	}
	started := time.Now()
	var timing pksummary.SummaryTimings
	result, revisions, reusable := summary2.VerifySummaryClaimsWithRevisionsMeasured(functions, external, &timing)
	phases := &s.metrics.SummaryCost.Phases
	phases.Kernel += uint64(time.Since(started))
	phases.Compile += uint64(timing.Compile)
	phases.Solve += uint64(timing.Solve)
	phases.Certify += uint64(timing.Certify)
	phases.Imports += uint64(timing.CapabilityImport)
	return result, revisions, reusable
}
