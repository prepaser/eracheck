package report

import "testing"

func TestAnalysisMetricsRecordsBackendAndFallbacks(t *testing.T) {
	var metrics Metrics
	metrics.RecordBackend(
		AnalysisBackendFactMaterialized, 42,
		FactFallbackUnresolvedSource|FactFallbackReferenceConflict,
	)
	metrics.RecordBackend(AnalysisBackendFact, 7, FactFallbackNone)
	metrics.RecordBackend(AnalysisBackendMap, 3, FactFallbackNone)
	metrics.RecordBackend(AnalysisBackendOverlay, 5, FactFallbackNone)
	metrics.RecordBackend(AnalysisBackendSmall, 11, FactFallbackNone)
	metrics.RejectProof()
	metrics.RecordShadowMismatch()
	metrics.RecordFormRound()
	metrics.RecordFormDiscovery(2, 17, 3)
	metrics.RecordFormFunctionSelection(1, 4)
	metrics.RecordSummaryVerification(3, 19)
	metrics.RecordSummarySyntaxCache(true, 0)
	metrics.RecordSummarySyntaxCache(false, 64)
	metrics.RecordProofCandidate(ProofCondition)
	metrics.RecordProofEmitted(ProofCondition)
	metrics.RecordProofSemanticCandidate(ProofCondition)
	metrics.RecordProofSemanticSubmitted(ProofCondition)
	metrics.RecordProofCandidate(ProofOutOfBounds)
	metrics.RecordProofSemanticCandidate(ProofOutOfBounds)
	metrics.RecordProofPreClaimSuppressed(ProofOutOfBounds, ProofPreClaimLineage)
	metrics.RecordProofSuppressed(ProofOutOfBounds, ProofSuppressedVerification)

	if metrics.CfgFunctions != 5 || metrics.CfgNodes != 68 ||
		metrics.hybridFunctions != 1 || metrics.hybridNodes != 42 ||
		metrics.factFunctions != 1 || metrics.factNodes != 7 ||
		metrics.mapFunctions != 1 || metrics.mapNodes != 3 ||
		metrics.overlayFunctions != 1 || metrics.overlayNodes != 5 ||
		metrics.smallFunctions != 1 || metrics.smallNodes != 11 {
		t.Fatalf("backend metrics = %+v", metrics)
	}
	if metrics.Fallback(FactFallbackUnresolvedSource) != 1 ||
		metrics.Fallback(FactFallbackReferenceConflict) != 1 ||
		metrics.Fallback(FactFallbackUnknownAlias) != 0 {
		t.Fatalf("fallback metrics = %+v", metrics)
	}
	if metrics.proofRejected != 1 || metrics.shadowMismatches != 1 ||
		metrics.formRounds != 1 || metrics.formFiles != 1 || metrics.formFunctions != 2 ||
		metrics.formNodes != 17 || metrics.formCalls != 3 || metrics.formCandidateFunctions != 1 ||
		metrics.formSkippedFunctions != 4 {
		t.Fatalf("work metrics = %+v", metrics)
	}
	if metrics.summaryComponents != 1 || metrics.summaryFunctions != 3 || metrics.summarySourceNodes != 19 ||
		metrics.summarySyntaxHits != 1 || metrics.summarySyntaxMisses != 1 || metrics.summarySyntaxBytes != 64 {
		t.Fatalf("summary metrics = %+v", metrics)
	}
	condition := metrics.ProofClaims[ProofCondition]
	if condition.Candidates != 1 || condition.Emitted != 1 ||
		condition.SemanticCandidates != 1 || condition.SemanticSubmitted != 1 ||
		!condition.SemanticReconciled() || condition.Suppressed[ProofSuppressedVerification] != 0 {
		t.Fatalf("condition proof metrics = %+v", condition)
	}
	rangeClaims := metrics.ProofClaims[ProofOutOfBounds]
	if rangeClaims.Candidates != 1 || rangeClaims.Emitted != 0 ||
		rangeClaims.SemanticCandidates != 1 || rangeClaims.SemanticSubmitted != 0 ||
		!rangeClaims.SemanticReconciled() || rangeClaims.PreSuppressed[ProofPreClaimLineage] != 1 ||
		rangeClaims.Suppressed[ProofSuppressedVerification] != 1 {
		t.Fatalf("range proof metrics = %+v", rangeClaims)
	}
}

func TestProofSemanticMetricsReconcileEachFamily(t *testing.T) {
	var metrics Metrics
	for kind := ProofClaimKind(0); kind < ProofClaimKindCount; kind++ {
		metrics.RecordProofSemanticCandidate(kind)
		if kind%2 == 0 {
			metrics.RecordProofSemanticSubmitted(kind)
		} else {
			metrics.RecordProofPreClaimSuppressed(kind, ProofPreClaimDuplicate)
		}
	}
	for kind := ProofClaimKind(0); kind < ProofClaimKindCount; kind++ {
		if claims := metrics.ProofClaims[kind]; !claims.SemanticReconciled() {
			t.Fatalf("%s semantic proof metrics do not reconcile: %+v", ProofClaimMetricName(kind), claims)
		}
	}
}

func TestProofLineageMetricsClassifySuppressionReasons(t *testing.T) {
	var metrics Metrics
	for reason := ProofLineageSuppressionReason(0); reason < ProofLineageSuppressionReasonCount; reason++ {
		metrics.RecordProofLineageSuppressed(ProofCondition, reason)
	}
	claims := metrics.ProofClaims[ProofCondition]
	if claims.PreSuppressed[ProofPreClaimLineage] != uint64(ProofLineageSuppressionReasonCount) {
		t.Fatalf("lineage aggregate = %+v", claims)
	}
	for reason := ProofLineageSuppressionReason(0); reason < ProofLineageSuppressionReasonCount; reason++ {
		if claims.lineageSuppressed[reason] != 1 {
			t.Fatalf("lineage reason %q = %d", ProofLineageSuppressionReasonName(reason), claims.lineageSuppressed[reason])
		}
		if ProofLineageSuppressionReasonName(reason) == "unknown" {
			t.Fatalf("missing lineage reason name for %d", reason)
		}
	}
}
