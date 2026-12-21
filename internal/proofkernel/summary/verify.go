// Package summary coordinates source-bound interprocedural verification.
package summary

import (
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func VerifySummaryClaims(functions []engine.SummaryFunction, external map[string]*engine.SummaryCapability) map[string]engine.SummaryVerification {
	return engine.VerifySummaryClaims(functions, external)
}

func VerifySummaryClaimsWithRevisionsMeasured(functions []engine.SummaryFunction, external map[string]*engine.SummaryCapability, timings *engine.SummaryTimings) (map[string]engine.SummaryVerification, map[string]source.Revision, bool) {
	return engine.VerifySummaryClaimsWithRevisionsMeasured(functions, external, timings)
}
