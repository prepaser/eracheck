package proof

import (
	"github.com/prepaser/eracheck/internal/flow/internal/execution"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
)

type terminalReportOrigin struct {
	file string
	line int
	code string
}

type verifiedTerminalReport struct {
	at      flowir.Location
	claim   proofClaim
	origins []terminalReportOrigin
}

func deferTerminalReport(r *WorkResult, at flowir.Location, verified proofClaim, origins []terminalReportOrigin) {
	// Verification runs while the caller state is live. Keep only the report data.
	claim := proofClaim{kind: verified.kind, severity: verified.severity, code: verified.code, message: verified.message,
		proofKind: verified.proofKind, facts: verified.facts, expressionSource: verified.expressionSource,
		value: flowvalue.Value{Dependencies: verified.value.Dependencies}}
	r.terminalReports = append(r.terminalReports, verifiedTerminalReport{at: at, claim: claim, origins: origins})
}

func (r *WorkResult) CollectTerminalReports(source *WorkResult) {
	r.terminalReports = append(r.terminalReports, source.terminalReports...)
	source.terminalReports = nil
}

func (r *WorkResult) FinishTerminalReports(sourceDiagnostics []model.DiagnosticCandidate) {
	if r.Audit != nil && len(r.Audit.pendingCuts) > 0 {
		defer r.reconcileCuts(sourceDiagnostics)
	}
	if len(r.terminalReports) == 0 {
		return
	}
	diagnosed := make(map[terminalReportOrigin]bool, len(r.Diagnostics)+len(sourceDiagnostics))
	for _, diagnostic := range r.Diagnostics {
		diagnosed[terminalReportOrigin{diagnostic.File, diagnostic.Line, diagnostic.Code}] = true
	}
	for _, candidate := range sourceDiagnostics {
		diagnosed[terminalReportOrigin{candidate.At.File, candidate.At.Line, candidate.Code}] = true
	}
	for _, queued := range r.terminalReports {
		duplicate := len(queued.origins) != 0
		for _, origin := range queued.origins {
			duplicate = duplicate && diagnosed[origin]
		}
		claim := queued.claim
		if duplicate {
			r.Metrics.RecordProofPreClaimSuppressed(claim.kind, flowreport.ProofPreClaimDuplicate)
			r.Audit.RecordProofOutcome(queued.at, claim, false, flowreport.ProofOutcomeSuppressed, flowreport.ProofOutcomeStageDedupe, "duplicate")
			continue
		}
		r.Metrics.RecordProofSemanticSubmitted(claim.kind)
		r.Metrics.RecordProofCandidate(claim.kind)
		emitVerifiedProofClaim(r, queued.at, claim)
	}
	r.terminalReports = nil
}

// Reporting can be deferred until all files and semantic diagnostics are
// available. Keep only source identities while the per-function graph is recycled.
type pendingCut struct {
	at                       flowir.Location
	code, expression, reason string
}

func (a *Era200AuditCollector) trackCuts(analysis cfgAnalysis) {
	if a == nil || a.Selection != nil && !a.Selection.ProofOutcomes && !a.Selection.ProofOutcomeSummary || analysis.outcomes == nil {
		return
	}
	for _, at := range analysis.outcomes.cuts {
		if !analysis.reachable[at] {
			continue
		}
		node := analysis.nodes[at]
		saved := analysis.outcomes.at(at)
		cut := pendingCut{at: node.Location(), expression: node.Text(), reason: "runtime-failure-without-publishable-witness"}
		if saved.Phase == execution.Construction {
			cut.reason = "construction-rejected-without-publishable-witness"
		}
		switch proof := saved.evidence.(type) {
		case verifiedTerminalCall:
			cut.code = terminalFailureCode(proof.fault.Kind)
			cut.reason = "terminal-call-context-not-confirmed"
		case *assignmentOutcome:
			cut.code = proof.claim.code
		case firstControlZeroProof, constructionZeroProof:
			cut.code = "ERA146"
		case statementFailure:
			if proof == nonUniqueFailure {
				cut.reason = "no-normal-completion-without-unique-first-failure"
			}
			if proof == rejectedCall {
				cut.reason = "call-admission-rejected"
			}
		case operandFailure:
			cut.expression = proof.source
		}
		a.pendingCuts = append(a.pendingCuts, cut)
	}
	if len(a.pendingCuts) > 0 && a.accounted == nil {
		a.accounted = make(map[terminalReportOrigin]bool)
	}
}

func (r *WorkResult) reconcileCuts(source []model.DiagnosticCandidate) {
	a := r.Audit
	accounted := a.accounted
	a.accounted = nil
	record := func(file string, line int, code string) {
		if code == "ERA200" {
			return
		}
		accounted[terminalReportOrigin{file, line, code}] = true
		accounted[terminalReportOrigin{file, line, ""}] = true
	}
	for _, d := range r.Diagnostics {
		record(d.File, d.Line, d.Code)
	}
	for _, d := range source {
		record(d.At.File, d.At.Line, d.Code)
	}
	for _, cut := range a.pendingCuts {
		if accounted[terminalReportOrigin{cut.at.File, cut.at.Line, cut.code}] {
			continue
		}
		const kind = flowreport.ProofRuntimeFailure
		r.Metrics.RecordProofSemanticCandidate(kind)
		r.Metrics.RecordProofPreClaimSuppressed(kind, flowreport.ProofPreClaimUnpublishedFailure)
		a.RecordProofOutcome(cut.at, proofClaim{kind: kind, code: cut.code, expressionSource: cut.expression}, false, flowreport.ProofOutcomeSuppressed, flowreport.ProofOutcomeStagePreClaim, cut.reason)
	}
	a.pendingCuts = nil
}
