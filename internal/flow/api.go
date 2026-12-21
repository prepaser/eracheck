package flow

import (
	flowproof "github.com/prepaser/eracheck/internal/flow/internal/proof"

	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/stagemetrics"
)

type Severity = flowreport.Severity

const (
	Error = flowreport.Error
	Warn  = flowreport.Warn
	Info  = flowreport.Info
)

type Diagnostic = flowreport.Diagnostic
type Proof = flowreport.Proof

type Options = model.Config

type AnalysisAudit = flowreport.AnalysisAudit
type AuditSelection = flowreport.AuditSelection

// AnalyzeProject and the audit variants consume the semantic result.
// Runtime checks must be private to this analysis.
func AnalyzeProject(
	root string,
	project model.Project,
	semanticResult *model.SemanticResult,
	options model.Config,
) (flowreport.Result, error) {
	analyzed, err := analyzeLoadedProjectWithTiming(root, project, semanticResult, options, nil)
	if err != nil {
		return flowreport.Result{}, err
	}
	return analyzed.result.Public(), nil
}

func AnalyzeProjectWithTiming(
	root string,
	project model.Project,
	semanticResult *model.SemanticResult,
	options model.Config,
	timer *stagemetrics.Collector,
) (flowreport.Result, error) {
	analyzed, err := analyzeLoadedProjectWithTiming(root, project, semanticResult, options, timer)
	if err != nil {
		return flowreport.Result{}, err
	}
	return analyzed.result.Public(), nil
}

func AnalyzeProjectAudit(
	root string,
	project model.Project,
	semanticResult *model.SemanticResult,
	options model.Config,
) (flowreport.Result, []flowreport.ERA200AuditRecord, error) {
	result, audits, err := AnalyzeProjectAuditsWithTiming(root, project, semanticResult, options, nil, AuditSelection{ERA200: true})
	return result, audits.ERA200, err
}

func AnalyzeProjectAudits(
	root string,
	project model.Project,
	semanticResult *model.SemanticResult,
	options model.Config,
) (flowreport.Result, flowreport.AnalysisAudit, error) {
	return AnalyzeProjectAuditsWithTiming(root, project, semanticResult, options, nil)
}

func AnalyzeProjectAuditsWithTiming(
	root string,
	project model.Project,
	semanticResult *model.SemanticResult,
	options model.Config,
	timer *stagemetrics.Collector,
	selection ...AuditSelection,
) (flowreport.Result, flowreport.AnalysisAudit, error) {
	return AnalyzeProjectedProjectAuditsWithTiming(root, project, semanticResult, options, timer, nil, selection...)
}

// AnalyzeProjectedProjectAuditsWithTiming limits final CFG reporting by file
// and function header line. A nil functions map selects all files and a nil
// line map selects all functions in that file. Semantics and summaries use
// the entire project. Event and recursive reachability require a full pass.
func AnalyzeProjectedProjectAuditsWithTiming(
	root string,
	project model.Project,
	semanticResult *model.SemanticResult,
	options Options,
	timer *stagemetrics.Collector,
	functions map[string]map[int]bool,
	selection ...AuditSelection,
) (flowreport.Result, flowreport.AnalysisAudit, error) {
	audit := &flowproof.Era200AuditCollector{}
	if len(selection) != 0 {
		audit.Selection = &selection[0]
	}
	finishProof := timer.Begin("proof")
	analyzed, err := analyzeLoadedProjectSelectedWithTiming(root, project, semanticResult, options, timer, functions, audit)
	finishProof()
	if err != nil {
		return flowreport.Result{}, flowreport.AnalysisAudit{}, err
	}
	audit.FinalizeProofOutcomes(analyzed.result.Metrics)
	if audit.Selection != nil && !audit.Selection.ProofOutcomes {
		audit.ProofOutcomes = nil
	}
	result := analyzed.result.Public()
	return result, flowreport.AnalysisAudit{
		ERA200: audit.Records, Selectors: audit.Selectors, Suppressions: audit.Suppressions,
		LineageSuppressions: audit.LineageSuppressions, ProofOutcomes: audit.ProofOutcomes,
		ProofOutcomeSummary: audit.ProofOutcomeSummary,
	}, nil
}

func MergeCandidates(result *flowreport.Result, groups ...[]model.DiagnosticCandidate) {
	working := &flowproof.WorkResult{Result: *result, Proofs: flowreport.ProofsEnabled(*result)}
	for _, candidates := range groups {
		flowproof.AddCandidates(working, candidates)
	}
	*result = working.Result
	flowproof.SortDiagnostics(result.Diagnostics)
}

// PublishProjection reconciles only source occurrences selected from complete,
// individually reconciled analysis runs.
func PublishProjection(result Result, outcomes []ProofOutcomeAuditRecord) (Result, []ProofOutcomeAuditSummary) {
	audit := flowproof.Era200AuditCollector{ProofOutcomes: outcomes}
	metrics := flowreport.ProjectionMetrics(result, outcomes)
	audit.FinalizeProofOutcomes(metrics)
	return flowreport.PublishResult(result, metrics), audit.ProofOutcomeSummary
}
