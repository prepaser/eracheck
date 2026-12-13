package proof

import (
	"reflect"
	"strings"
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"
	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestSelectedLineageSuppressionRetainsProofOutcome(t *testing.T) {
	context := lineageSuppressionContext{
		at: flowir.Location{File: "MAIN.ERB", Line: 8, Column: 1}, kind: flowreport.ProofCondition,
		reason: flowreport.ProofLineageUnsupportedDependency, expression: "VALUE", dependencies: "Z\x1fA",
	}
	all := &Era200AuditCollector{}
	selected := &Era200AuditCollector{Selection: &flowreport.AuditSelection{ProofOutcomes: true}}
	all.SuppressLineage(context)
	selected.SuppressLineage(context)
	if len(all.LineageSuppressions) != 1 || len(selected.LineageSuppressions) != 0 || len(selected.ProofOutcomes) != 1 ||
		!reflect.DeepEqual(selected.ProofOutcomes, all.ProofOutcomes) {
		t.Fatalf("all=%+v selected=%+v", all, selected)
	}
}

func TestAnalysisAuditRecordsConditionLineageSuppression(t *testing.T) {
	collector := Era200AuditCollector{sourceDigests: map[string]string{"MAIN.ERB": strings.Repeat("a", 64)}}
	collector.SuppressLineage(lineageSuppressionContext{
		at: flowir.Location{File: "MAIN.ERB", Line: 8, Column: 1}, function: "MAIN", kind: flowreport.ProofCondition,
		reason: flowreport.ProofLineageUnsupportedDependency, expression: "ZERO()", dependencies: "$FUNC:ZERO",
	})
	if len(collector.LineageSuppressions) != 1 {
		t.Fatalf("lineage suppressions = %#v", collector.LineageSuppressions)
	}
	record := collector.LineageSuppressions[0]
	if record.Kind != "condition" || record.Reason != "unsupported-dependency" || record.Line != 8 || record.Expression != "ZERO()" || len(record.SourceSHA256) != 64 {
		t.Fatalf("lineage suppression = %#v", record)
	}
}

func TestAnalysisAuditRecordsConditionLineageFailureFrontier(t *testing.T) {
	digest := strings.Repeat("a", 64)
	collector := Era200AuditCollector{sourceDigests: map[string]string{"MAIN.ERB": digest}}
	failure := &runtimeFactLineageFailure{fact: "VALUE", result: pklineage.RuntimeFactLineageResult{
		Trace:   pklineage.RuntimeFactLineageTrace{Fact: "VALUE", Value: pkvalue.Constant(1)},
		Failure: pklineage.RuntimeFactLineageFailure{Kind: pklineage.RuntimeFactLineageUnsupportedOpcode, CFGNode: -1, Expected: pkvalue.Constant(1), Command: "OPAQUE"},
	}}
	collector.SuppressLineage(lineageSuppressionContext{at: flowir.Location{File: "MAIN.ERB", Line: 2, Column: 1}, kind: flowreport.ProofCondition, reason: flowreport.ProofLineageMutableOriginUnverified, expression: "VALUE", dependencies: "VALUE", failure: failure})
	if len(collector.LineageSuppressions) != 1 {
		t.Fatalf("suppressions = %#v", collector.LineageSuppressions)
	}
	record := collector.LineageSuppressions[0]
	if record.Fact != "VALUE" || record.FailureKind != "unsupported-opcode" || record.FailureLine != 0 || len(record.TraceSHA256) != 64 || record.Expected != pkvalue.Constant(1) {
		t.Fatalf("suppression = %#v", record)
	}
}

func TestAnalysisAuditRecordsProofOutcomeTerminalState(t *testing.T) {
	digest := strings.Repeat("b", 64)
	collector := Era200AuditCollector{sourceDigests: map[string]string{"MAIN.ERB": digest}}
	claim := proofClaim{kind: flowreport.ProofCondition, code: "ERA200", expressionSource: "VALUE != 0", value: abstractValue{Dependencies: "VALUE\x1f$FUNC:VALUE"}}
	collector.RecordProofOutcome(flowir.Location{File: "MAIN.ERB", Line: 4, Column: 2}, claim, true, flowreport.ProofOutcomeEmitted, flowreport.ProofOutcomeStageReport, "")
	collector.RecordPreClaimSuppression(flowir.Location{File: "MAIN.ERB", Line: 5, Column: 1}, flowreport.ProofCondition, "missing-fact", "VALUE", "VALUE")
	if len(collector.ProofOutcomes) != 2 {
		t.Fatalf("proof outcomes = %#v", collector.ProofOutcomes)
	}
	if got := collector.ProofOutcomes[0]; got.CandidateID != 1 || got.Identity == "" || got.Status != flowreport.ProofOutcomeEmitted || got.Code != "ERA200" || got.SourceSHA256 != digest || len(got.Dependencies) != 2 || got.Expression != "VALUE != 0" {
		t.Fatalf("emitted outcome = %#v", got)
	}
	if got := collector.ProofOutcomes[1]; got.CandidateID != 2 || got.Status != flowreport.ProofOutcomeSuppressed || got.Stage != flowreport.ProofOutcomeStageLineage || got.Reason != "missing-fact" || got.Expression != "VALUE" {
		t.Fatalf("suppressed outcome = %#v", got)
	}
	metrics := &flowreport.Metrics{}
	metrics.RecordProofSemanticCandidate(flowreport.ProofCondition)
	metrics.RecordProofSemanticCandidate(flowreport.ProofCondition)
	metrics.RecordProofSemanticSubmitted(flowreport.ProofCondition)
	metrics.RecordProofCandidate(flowreport.ProofCondition)
	metrics.RecordProofEmitted(flowreport.ProofCondition)
	metrics.RecordProofPreClaimSuppressed(flowreport.ProofCondition, flowreport.ProofPreClaimLineage)
	collector.FinalizeProofOutcomes(metrics)
	if len(collector.ProofOutcomeSummary) != int(flowreport.ProofClaimKindCount) || !collector.ProofOutcomeSummary[flowreport.ProofCondition].Reconciled {
		t.Fatalf("proof outcome summary = %#v", collector.ProofOutcomeSummary)
	}
	for _, duplicate := range []bool{false, true} {
		broken := collector
		broken.ProofOutcomeSummary = nil
		broken.ProofOutcomes = append([]flowreport.ProofOutcomeAuditRecord(nil), collector.ProofOutcomes...)
		if duplicate {
			broken.ProofOutcomes = append(broken.ProofOutcomes, broken.ProofOutcomes[0])
		} else {
			broken.ProofOutcomes = broken.ProofOutcomes[1:]
		}
		broken.FinalizeProofOutcomes(metrics)
		if broken.ProofOutcomeSummary[flowreport.ProofCondition].Reconciled {
			t.Fatalf("incorrect terminal count reconciled: duplicate=%v", duplicate)
		}
	}
}

func TestSummaryOnlyReconcilesWithoutDetailedOutcomes(t *testing.T) {
	detailed := &Era200AuditCollector{}
	summaryOnly := &Era200AuditCollector{Selection: &flowreport.AuditSelection{ProofOutcomeSummary: true}}
	metrics := &flowreport.Metrics{}
	for kind := range flowreport.ProofClaimKindCount {
		claim := proofClaim{kind: kind}
		for range 3 {
			metrics.RecordProofSemanticCandidate(kind)
		}
		for range 2 {
			metrics.RecordProofSemanticSubmitted(kind)
			metrics.RecordProofCandidate(kind)
		}
		metrics.RecordProofEmitted(kind)
		metrics.RecordProofSuppressed(kind, flowreport.ProofSuppressedVerification)
		metrics.RecordProofPreClaimSuppressed(kind, flowreport.ProofPreClaimLineage)
		for _, collector := range []*Era200AuditCollector{detailed, summaryOnly} {
			collector.RecordProofOutcome(flowir.Location{}, claim, true, flowreport.ProofOutcomeEmitted, flowreport.ProofOutcomeStageReport, "")
			collector.RecordProofOutcome(flowir.Location{}, claim, true, flowreport.ProofOutcomeSuppressed, flowreport.ProofOutcomeStageLineage, "verification")
			collector.RecordPreClaimSuppression(flowir.Location{}, kind, "missing-fact", "", "")
		}
	}
	detailed.FinalizeProofOutcomes(metrics)
	summaryOnly.FinalizeProofOutcomes(metrics)
	if !reflect.DeepEqual(summaryOnly.ProofOutcomeSummary, detailed.ProofOutcomeSummary) {
		t.Fatalf("summary-only=%+v detailed=%+v", summaryOnly.ProofOutcomeSummary, detailed.ProofOutcomeSummary)
	}
	if len(summaryOnly.ProofOutcomes) != 0 || summaryOnly.nextProofOutcomeID != 0 || summaryOnly.proofOutcomeKeys != nil {
		t.Fatalf("summary-only collected detailed outcomes: %+v", summaryOnly)
	}
	for _, summary := range summaryOnly.ProofOutcomeSummary {
		if !summary.Reconciled {
			t.Fatalf("outcome count failed reconciliation: %+v", summary)
		}
	}
}

func TestERA200AuditClassifiesCauseKindsNotOriginCount(t *testing.T) {
	explicit := pkclaims.UnreachableCause{Kind: pkclaims.UnreachableCauseExplicitTransfer}
	branch := pkclaims.UnreachableCause{Kind: pkclaims.UnreachableCauseBranch}
	empty := pkclaims.UnreachableCause{Kind: pkclaims.UnreachableCauseEmptyCase}
	if got := auditWitnessRegionCause([]pkclaims.UnreachableCause{explicit, explicit}); got != flowreport.ERA200CauseExplicitTransfer {
		t.Fatalf("homogeneous causes = %q", got)
	}
	if got := auditWitnessRegionCause([]pkclaims.UnreachableCause{explicit, branch}); got != flowreport.ERA200CauseMultiple {
		t.Fatalf("mixed causes = %q", got)
	}
	if got := auditWitnessRegionCause(nil); got != flowreport.ERA200CauseStructural {
		t.Fatalf("missing causes = %q", got)
	}
	if got := auditWitnessRegionCause([]pkclaims.UnreachableCause{empty}); got != flowreport.ERA200CauseEmptyCase || auditRegionOriginCause(got) != flowreport.ERA200OriginEmptyCase {
		t.Fatalf("empty CASE cause = %q", got)
	}
}
