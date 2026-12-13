package proof

import (
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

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
	r.candidateLocations = nil
	r.candidateSeen = nil
	r.candidateIndexed = 0
	r.deferredGuardIndexes = nil
}
