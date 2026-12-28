package proof

import (
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	"github.com/prepaser/eracheck/internal/model"
)

// WorkResult owns the mutable state used while a project is analyzed.
// Result remains the detached public value returned by the flow API.
type WorkResult struct {
	flowreport.Result
	Proofs               bool                `json:"-"`
	Metrics              *flowreport.Metrics `json:"-"`
	strictProofs         bool
	Audit                *Era200AuditCollector              `json:"-"`
	SummaryRuntimeProof  *flowcertificate.SourceAuthorities `json:"-"`
	DeferredForRanges    []deferredForRangeClaim            `json:"-"`
	RuntimeChecks        []model.RuntimeDiagnostic          `json:"-"`
	RuntimeCheckIndex    map[model.StatementID][]int        `json:"-"`
	RuntimeExcluded      map[model.StatementID]bool         `json:"-"`
	CycleCallSites       CycleCallSites                     `json:"-"`
	LoadTimeReduction    bool                               `json:"-"`
	arrayIndexLoopSource *flowcertificate.ForSourceView
	reportedLoopIndexes  map[loopIndexReportKey]bool
	candidateLocations   map[model.Location]bool
	candidateSeen        map[candidateDiagnosticKey]bool
	candidateIndexed     int
	deferredGuardIndexes map[model.StatementID]deferredGuardIndex
	terminalReports      []verifiedTerminalReport
}

func NewAnalysisResult(schemaVersion, files int, proofs bool, analysis *model.AnalysisInfo) *WorkResult {
	return &WorkResult{Result: flowreport.Result{
		SchemaVersion: schemaVersion,
		Files:         files,
		Diagnostics:   []flowreport.Diagnostic{},
		Analysis:      analysis,
	}, Proofs: proofs}
}

func (r *WorkResult) Public() flowreport.Result {
	if r == nil {
		return flowreport.Result{}
	}
	r.Detach()
	r.Result = flowreport.WithProofs(r.Result, r.Proofs)
	return flowreport.PublishResult(r.Result, r.Metrics)
}

// Detach releases references from a public result to project-lifetime analysis
// state. Metrics are value data, so keep an independent snapshot for callers.
func (r *WorkResult) Detach() {
	if r == nil {
		return
	}
	r.Audit = nil
	r.SummaryRuntimeProof = nil
	r.reportedLoopIndexes = nil
	r.candidateLocations = nil
	r.candidateSeen = nil
	r.candidateIndexed = 0
	r.deferredGuardIndexes = nil
}

type loopIndexReportKey struct {
	file       string
	statement  model.StatementID
	expression string
	array      string
	axis       int
}

func (r *WorkResult) CollectLoopIndexReports(other *WorkResult) {
	if len(other.reportedLoopIndexes) == 0 {
		return
	}
	if r.reportedLoopIndexes == nil {
		r.reportedLoopIndexes = make(map[loopIndexReportKey]bool, len(other.reportedLoopIndexes))
	}
	for key := range other.reportedLoopIndexes {
		r.reportedLoopIndexes[key] = true
	}
	other.reportedLoopIndexes = nil
}

func (r *WorkResult) markLoopIndex(at flowir.Location, claim proofClaim) {
	if r.reportedLoopIndexes == nil {
		r.reportedLoopIndexes = make(map[loopIndexReportKey]bool)
	}
	r.reportedLoopIndexes[loopIndexReportKey{at.File, claim.statement, claim.source, claim.arrayName, claim.arrayDimension}] = true
}

func (r *WorkResult) hasLoopIndex(at flowir.Location, statement model.StatementID, expression string, array string, axis int) bool {
	return r.reportedLoopIndexes[loopIndexReportKey{at.File, statement, expression, array, axis}]
}

func (r *WorkResult) CopyLoopIndexReports(other *WorkResult) {
	r.reportedLoopIndexes = other.reportedLoopIndexes
}
