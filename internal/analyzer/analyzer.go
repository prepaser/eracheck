// Package analyzer statically checks Emuera-compatible erabasic source files.
package analyzer

import (
	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/flow"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/stagemetrics"
)

type Severity = contracts.Severity

const (
	Error = contracts.Error
	Warn  = contracts.Warn
	Info  = contracts.Info
)

type Diagnostic = flow.Diagnostic
type Proof = flow.Proof
type Result = flow.Result
type Options = flow.Options
type ERA200AuditRecord = flow.ERA200AuditRecord
type ERA200AuditOrigin = flow.ERA200AuditOrigin
type SelectorAuditRecord = flow.SelectorAuditRecord
type LineageSuppressionAuditRecord = flow.LineageSuppressionAuditRecord
type ProofOutcomeAuditRecord = flow.ProofOutcomeAuditRecord
type ProofOutcomeAuditSummary = flow.ProofOutcomeAuditSummary
type AuditSelection = flow.AuditSelection

type AnalysisAudit struct {
	Inputs              []string `json:"-"`
	ERA200              []ERA200AuditRecord
	Selectors           []SelectorAuditRecord
	Suppressions        []model.SuppressionAuditRecord
	LineageSuppressions []flow.LineageSuppressionAuditRecord
	ProofOutcomes       []ProofOutcomeAuditRecord
	ProofOutcomeSummary []ProofOutcomeAuditSummary
}

func Analyze(root string) (Result, error) { return AnalyzeWithOptions(root, Options{}) }

func AnalyzeWithOptions(root string, options Options) (Result, error) {
	return analyzeWithStageTimer(root, options, nil)
}

func AnalyzeWithOptionsAudit(root string, options Options) (Result, []ERA200AuditRecord, error) {
	result, audits, err := AnalyzeWithOptionsSelectedAudits(root, options, AuditSelection{ERA200: true})
	return result, audits.ERA200, err
}

func AnalyzeWithOptionsAudits(root string, options Options) (Result, AnalysisAudit, error) {
	timer := stagemetrics.AuditTimer()
	defer timer.Close()
	return analyzeWithStageAudits(root, options, timer)
}

func AnalyzeWithOptionsSelectedAudits(root string, options Options, selection AuditSelection) (Result, AnalysisAudit, error) {
	timer := stagemetrics.AuditTimer()
	defer timer.Close()
	return analyzeWithStageAudits(root, options, timer, selection)
}
