package report

import (
	"sort"
)

// AnalysisMetrics returns non-result counters for profiling callers. The
// values are detached snapshots and do not affect the public result.
func AnalysisMetrics(result Result) []AnalysisMetric {
	return analysisMetricsSnapshot(result.metrics)
}

func detachedMetrics(metrics *Metrics) *Metrics {
	if metrics == nil {
		return nil
	}
	detached := *metrics
	return &detached
}

func analysisMetricsSnapshot(metrics *Metrics) []AnalysisMetric {
	var empty Metrics
	m := metrics
	if m == nil {
		m = &empty
	}
	entries := []AnalysisMetric{
		{Name: "cfg-functions/op", Value: m.CfgFunctions},
		{Name: "cfg-nodes/op", Value: m.CfgNodes},
		{Name: "map-state-lease-peak/op", Value: m.mapLeasePeak},
		{Name: "ordinary-terminal-proof-probes/op", Value: m.OrdinaryTerminalProofProbes},
		{Name: "summary-components/op", Value: m.summaryComponents},
		{Name: "summary-functions/op", Value: m.summaryFunctions},
		{Name: "summary-transfers/op", Value: m.SummaryTransfers},
		{Name: "summary-post-propagations/op", Value: m.SummaryPostPropagations},
		{Name: "summary-post-cache-hits/op", Value: m.SummaryPostCacheHits},
		{Name: "summary-post-cache-eligible/op", Value: m.SummaryPostCacheEligible},
		{Name: "summary-post-cache-excluded-disabled/op", Value: m.SummaryPostCacheExcludedDisabled},
		{Name: "summary-post-cache-excluded-small/op", Value: m.SummaryPostCacheExcludedSmall},
		{Name: "summary-post-cache-excluded-graph/op", Value: m.SummaryPostCacheExcludedGraph},
		{Name: "summary-post-cache-excluded-return-calls/op", Value: m.SummaryPostCacheExcludedReturnCalls},
		{Name: "summary-post-cache-excluded-call-free/op", Value: m.SummaryPostCacheExcludedCallFree},
		{Name: "summary-effect-merges/op", Value: m.SummaryEffectMerges},
		{Name: "summary-effect-merge-skips/op", Value: m.SummaryEffectMergeSkips},
		{Name: "summary-source-nodes/op", Value: m.summarySourceNodes},
		{Name: "form-rounds/op", Value: m.formRounds},
		{Name: "form-discovery-files/op", Value: m.formFiles},
		{Name: "form-discovery-candidate-functions/op", Value: m.formCandidateFunctions},
		{Name: "form-discovery-skipped-functions/op", Value: m.formSkippedFunctions},
		{Name: "form-discovery-functions/op", Value: m.formFunctions},
		{Name: "form-discovery-nodes/op", Value: m.formNodes},
		{Name: "form-discovery-calls/op", Value: m.formCalls},
		{Name: "proof-rejected/op", Value: m.proofRejected},
		{Name: "proof-shadow-mismatches/op", Value: m.shadowMismatches},
	}
	for kind := ProofClaimKind(0); kind < ProofClaimKindCount; kind++ {
		claims := m.ProofClaims[kind]
		name := ProofClaimMetricName(kind)
		entries = append(entries,
			AnalysisMetric{Name: "proof-" + name + "-candidates/op", Value: claims.Candidates},
			AnalysisMetric{Name: "proof-" + name + "-emitted/op", Value: claims.Emitted},
			AnalysisMetric{Name: "proof-" + name + "-semantic-candidates/op", Value: claims.SemanticCandidates},
			AnalysisMetric{Name: "proof-" + name + "-semantic-submitted/op", Value: claims.SemanticSubmitted},
		)
	}
	entries = append(entries, summaryCostAnalysisMetrics(*m)...)
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
	return entries
}

type Metrics struct {
	CfgFunctions                        uint64 `json:"-"`
	CfgNodes                            uint64 `json:"-"`
	OrdinaryTerminalProofProbes         uint64 `json:"-"`
	mapFunctions                        uint64
	mapNodes                            uint64
	factFunctions                       uint64
	factNodes                           uint64
	hybridFunctions                     uint64
	hybridNodes                         uint64
	overlayFunctions                    uint64
	overlayNodes                        uint64
	smallFunctions                      uint64
	smallNodes                          uint64
	fallbacks                           [5]uint64
	proofRejected                       uint64
	shadowMismatches                    uint64
	mapLeaseAcquires                    uint64
	mapLeaseReuses                      uint64
	mapLeaseReleases                    uint64
	mapLeasePeak                        uint64
	formRounds                          uint64
	formFiles                           uint64
	formFunctions                       uint64
	formNodes                           uint64
	formCalls                           uint64
	formCandidateFunctions              uint64
	formSkippedFunctions                uint64
	summaryComponents                   uint64
	summaryFunctions                    uint64
	SummaryTransfers                    uint64 `json:"-"`
	SummaryPostPropagations             uint64 `json:"-"`
	SummaryPostCacheHits                uint64 `json:"-"`
	SummaryPostCacheEligible            uint64 `json:"-"`
	SummaryPostCacheExcludedDisabled    uint64 `json:"-"`
	SummaryPostCacheExcludedSmall       uint64 `json:"-"`
	SummaryPostCacheExcludedGraph       uint64 `json:"-"`
	SummaryPostCacheExcludedReturnCalls uint64 `json:"-"`
	SummaryPostCacheExcludedCallFree    uint64 `json:"-"`
	SummaryEffectMerges                 uint64 `json:"-"`
	SummaryEffectMergeSkips             uint64 `json:"-"`
	summarySourceNodes                  uint64
	summarySyntaxHits                   uint64
	summarySyntaxMisses                 uint64
	summarySyntaxBytes                  uint64
	SummaryCost                         summaryCostMetrics                     `json:"-"`
	SummaryCostTiming                   bool                                   `json:"-"`
	ProofClaims                         [ProofClaimKindCount]proofClaimMetrics `json:"-"`
}

type proofClaimMetrics struct {
	SemanticCandidates uint64                                `json:"-"`
	SemanticSubmitted  uint64                                `json:"-"`
	Candidates         uint64                                `json:"-"`
	Emitted            uint64                                `json:"-"`
	Suppressed         [ProofSuppressionCount]uint64         `json:"-"`
	PreSuppressed      [ProofPreClaimSuppressionCount]uint64 `json:"-"`
	lineageSuppressed  [ProofLineageSuppressionReasonCount]uint64
}

func (m *Metrics) AcquireMapLease(reused bool, live int) {
	if m == nil {
		return
	}
	m.mapLeaseAcquires++
	if reused {
		m.mapLeaseReuses++
	}
	m.mapLeasePeak = max(m.mapLeasePeak, uint64(live))
}

func (m *Metrics) ReleaseMapLease() {
	if m != nil {
		m.mapLeaseReleases++
	}
}

func (m *Metrics) RecordBackend(
	backend AnalysisBackend,
	nodes int,
	fallbacks FactNativeFallback,
) {
	if m == nil {
		return
	}
	n := uint64(nodes)
	m.CfgFunctions++
	m.CfgNodes += n
	switch backend {
	case AnalysisBackendFact:
		m.factFunctions++
		m.factNodes += n
	case AnalysisBackendFactMaterialized:
		m.hybridFunctions++
		m.hybridNodes += n
	case AnalysisBackendOverlay:
		m.overlayFunctions++
		m.overlayNodes += n
	case AnalysisBackendSmall:
		m.smallFunctions++
		m.smallNodes += n
	default:
		m.mapFunctions++
		m.mapNodes += n
	}
	for i := range m.fallbacks {
		if fallbacks&(1<<i) != 0 {
			m.fallbacks[i]++
		}
	}
}

func (m Metrics) Fallback(reason FactNativeFallback) uint64 {
	for i := range m.fallbacks {
		if reason == 1<<i {
			return m.fallbacks[i]
		}
	}
	return 0
}

func (m *Metrics) RejectProof() {
	if m != nil {
		m.proofRejected++
	}
}

func (m *Metrics) RecordShadowMismatch() {
	if m != nil {
		m.shadowMismatches++
	}
}

func (m *Metrics) RecordFormRound() {
	if m != nil {
		m.formRounds++
	}
}

func (m *Metrics) RecordFormDiscovery(functions, nodes, calls int) {
	if m == nil {
		return
	}
	m.formFiles++
	m.formFunctions += uint64(functions)
	m.formNodes += uint64(nodes)
	m.formCalls += uint64(calls)
}

func (m *Metrics) RecordFormFunctionSelection(candidates, skipped int) {
	if m == nil {
		return
	}
	if candidates > 0 {
		m.formCandidateFunctions += uint64(candidates)
	}
	if skipped > 0 {
		m.formSkippedFunctions += uint64(skipped)
	}
}

func (m *Metrics) RecordSummaryVerification(functions, sourceNodes int) {
	if m == nil {
		return
	}
	m.summaryComponents++
	m.summaryFunctions += uint64(functions)
	m.summarySourceNodes += uint64(sourceNodes)
}

func (m *Metrics) RecordSummarySyntaxCache(hit bool, bytes int) {
	if m == nil {
		return
	}
	if hit {
		m.summarySyntaxHits++
	} else {
		m.summarySyntaxMisses++
	}
	if bytes > 0 {
		m.summarySyntaxBytes += uint64(bytes)
	}
}

func (m *Metrics) RecordProofCandidate(kind ProofClaimKind) {
	if m != nil && kind < ProofClaimKindCount {
		m.ProofClaims[kind].Candidates++
	}
}

func (m *Metrics) RecordProofSemanticCandidate(kind ProofClaimKind) {
	if m != nil && kind < ProofClaimKindCount {
		m.ProofClaims[kind].SemanticCandidates++
	}
}

func (m *Metrics) RecordProofSemanticSubmitted(kind ProofClaimKind) {
	if m != nil && kind < ProofClaimKindCount {
		m.ProofClaims[kind].SemanticSubmitted++
	}
}

func (m *Metrics) RecordProofEmitted(kind ProofClaimKind) {
	if m != nil && kind < ProofClaimKindCount {
		m.ProofClaims[kind].Emitted++
	}
}

func (m *Metrics) RecordProofSuppressed(kind ProofClaimKind, reason ProofSuppression) {
	if m != nil && kind < ProofClaimKindCount && reason < ProofSuppressionCount {
		m.ProofClaims[kind].Suppressed[reason]++
	}
}

func (m *Metrics) RecordProofPreClaimSuppressed(kind ProofClaimKind, reason ProofPreClaimSuppression) {
	if m != nil && kind < ProofClaimKindCount && reason < ProofPreClaimSuppressionCount {
		m.ProofClaims[kind].PreSuppressed[reason]++
	}
}

func (m *Metrics) RecordProofLineageSuppressed(kind ProofClaimKind, reason ProofLineageSuppressionReason) {
	if m == nil || kind >= ProofClaimKindCount || reason >= ProofLineageSuppressionReasonCount {
		return
	}
	m.RecordProofPreClaimSuppressed(kind, ProofPreClaimLineage)
	m.ProofClaims[kind].lineageSuppressed[reason]++
}

func ProofLineageSuppressionReasonName(reason ProofLineageSuppressionReason) string {
	switch reason {
	case ProofLineageUnsupportedDependency:
		return "unsupported-dependency"
	case ProofLineageMissingFact:
		return "missing-fact"
	case ProofLineageNamedReadUnverified:
		return "named-read-unverified"
	case ProofLineageResourceOriginUnverified:
		return "resource-origin-unverified"
	case ProofLineageMutableOriginUnverified:
		return "mutable-origin-unverified"
	case ProofLineageUncertainAliasEffectControl:
		return "uncertain-alias-effect-control"
	default:
		return "unknown"
	}
}

func (m proofClaimMetrics) SemanticReconciled() bool {
	preSuppressed := uint64(0)
	for _, count := range m.PreSuppressed {
		preSuppressed += count
	}
	return m.SemanticCandidates == m.SemanticSubmitted+preSuppressed
}

func ProofClaimMetricName(kind ProofClaimKind) string {
	switch kind {
	case ProofCondition:
		return "condition"
	case ProofUnreachable:
		return "unreachable"
	case ProofLiteralDisabled:
		return "literal-disabled"
	case ProofConstDisabled:
		return "const-disabled"
	case ProofGateDisabled:
		return "gate-disabled"
	case ProofGateCondition:
		return "gate-condition"
	case ProofZeroDivisor:
		return "zero-divisor"
	case ProofOutOfBounds:
		return "out-of-bounds"
	case ProofRangeOutOfBounds:
		return "range-out-of-bounds"
	case ProofCharacterFailure:
		return "character"
	case ProofNamedRangeFailure:
		return "named-range"
	case ProofRuntimeFailure:
		return "runtime-failure"
	default:
		return "unknown"
	}
}

func ProjectionMetrics(result Result, outcomes []ProofOutcomeAuditRecord) *Metrics {
	metrics := detachedMetrics(result.metrics)
	if metrics == nil {
		metrics = &Metrics{}
	}
	clear(metrics.ProofClaims[:])
	kinds := make(map[string]ProofClaimKind, ProofClaimKindCount)
	for kind := range ProofClaimKindCount {
		kinds[ProofClaimMetricName(kind)] = kind
	}
	for i, row := range outcomes {
		outcomes[i].CandidateID = uint64(i) + 1
		kind := kinds[row.Kind]
		metrics.RecordProofSemanticCandidate(kind)
		if !row.Submitted {
			metrics.RecordProofPreClaimSuppressed(kind, ProofPreClaimProjection)
			continue
		}
		metrics.RecordProofSemanticSubmitted(kind)
		metrics.RecordProofCandidate(kind)
		if row.Status == ProofOutcomeEmitted {
			metrics.RecordProofEmitted(kind)
		} else {
			metrics.RecordProofSuppressed(kind, ProofSuppressedVerification)
		}
	}
	return metrics
}
