package report

import (
	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

type Severity = contracts.Severity

const (
	Error = contracts.Error
	Warn  = contracts.Warn
	Info  = contracts.Info
)

type AnalysisMetric struct {
	Name  string
	Value uint64
}

type Diagnostic struct {
	File     string   `json:"file"`
	Line     int      `json:"line"`
	Column   int      `json:"column"`
	Severity Severity `json:"severity"`
	Code     string   `json:"code"`
	Message  string   `json:"message"`
	Proof    *Proof   `json:"proof,omitempty"`
}

type Proof struct {
	Kind       string   `json:"kind"`
	Facts      []string `json:"facts"`
	References []string `json:"references"`
}

type AnalysisAudit struct {
	ERA200              []ERA200AuditRecord
	Selectors           []SelectorAuditRecord
	Suppressions        []model.SuppressionAuditRecord
	LineageSuppressions []LineageSuppressionAuditRecord
	ProofOutcomes       []ProofOutcomeAuditRecord
	ProofOutcomeSummary []ProofOutcomeAuditSummary
}

type AuditSelection struct {
	ERA200              bool
	Selectors           bool
	Suppressions        bool
	LineageSuppressions bool
	ProofOutcomes       bool
	ProofOutcomeSummary bool
}

type SelectorAuditSelector string

const (
	SelectorAuditARG    SelectorAuditSelector = "ARG"
	SelectorAuditTarget SelectorAuditSelector = "TARGET"
)

type SelectorAuditShape string

const (
	SelectorAuditSameStatementCopy SelectorAuditShape = "same-statement-copy"
	SelectorAuditReachingWriteRead SelectorAuditShape = "reaching-write-read"
)

type SelectorAuditRecord struct {
	File            string                `json:"file"`
	Function        string                `json:"function"`
	Variable        string                `json:"variable"`
	Index           int                   `json:"index"`
	WriteLine       int                   `json:"writeLine"`
	WriteColumn     int                   `json:"writeColumn"`
	WriteSelector   SelectorAuditSelector `json:"writeSelector"`
	WriteExpression string                `json:"writeExpression"`
	ReadLine        int                   `json:"readLine"`
	ReadColumn      int                   `json:"readColumn"`
	ReadSelector    SelectorAuditSelector `json:"readSelector"`
	ReadExpression  string                `json:"readExpression"`
	Shape           SelectorAuditShape    `json:"shape"`
}

type ERA200AuditKind string

const (
	ERA200AuditCondition           ERA200AuditKind = "condition"
	ERA200AuditRegion              ERA200AuditKind = "unreachable-region"
	ERA200AuditLiteralArgumentGate ERA200AuditKind = "literal-argument-gate"
)

type LineageSuppressionAuditRecord struct {
	File                string        `json:"file"`
	Function            string        `json:"function"`
	Line                int           `json:"line"`
	Column              int           `json:"column"`
	Kind                string        `json:"kind"`
	Reason              string        `json:"reason"`
	Expression          string        `json:"expression"`
	Dependencies        []string      `json:"dependencies"`
	SourceSHA256        string        `json:"sourceSHA256"`
	Fact                string        `json:"fact,omitempty"`
	FailureKind         string        `json:"failureKind,omitempty"`
	FailureCommand      string        `json:"failureCommand,omitempty"`
	FailureTarget       string        `json:"failureTarget,omitempty"`
	FailureEffect       string        `json:"failureEffect,omitempty"`
	FailureFile         string        `json:"failureFile,omitempty"`
	FailureLine         int           `json:"failureLine,omitempty"`
	FailureColumn       int           `json:"failureColumn,omitempty"`
	FailureSourceSHA256 string        `json:"failureSourceSHA256,omitempty"`
	Expected            pkvalue.Value `json:"expected,omitempty"`
	Actual              pkvalue.Value `json:"actual,omitempty"`
	TraceSHA256         string        `json:"traceSHA256,omitempty"`
	TraceNodes          int           `json:"traceNodes,omitempty"`
	TraceEdges          int           `json:"traceEdges,omitempty"`
	FrontierNodes       int           `json:"frontierNodes,omitempty"`
}

type ProofOutcomeAuditRecord struct {
	Replay          *model.AuditReplayContext `json:"replay,omitempty"`
	Engine          string                    `json:"engine,omitempty"`
	CandidateID     uint64                    `json:"candidateID"`
	Occurrence      uint64                    `json:"occurrence"`
	Identity        string                    `json:"identity"`
	Submitted       bool                      `json:"submitted"`
	File            string                    `json:"file"`
	Line            int                       `json:"line"`
	Column          int                       `json:"column"`
	Kind            string                    `json:"kind"`
	Code            string                    `json:"code,omitempty"`
	Status          string                    `json:"status"`
	Stage           string                    `json:"stage"`
	Reason          string                    `json:"reason,omitempty"`
	Expression      string                    `json:"expression,omitempty"`
	Dependencies    []string                  `json:"dependencies,omitempty"`
	SourceSHA256    string                    `json:"sourceSHA256,omitempty"`
	FailureNode     int                       `json:"failureNode,omitempty"`
	FailureExpected *pkvalue.Value            `json:"failureExpected,omitempty"`
	FailureActual   *pkvalue.Value            `json:"failureActual,omitempty"`
}

type ProofOutcomeAuditSummary struct {
	Kind                   string `json:"kind"`
	SemanticCandidates     uint64 `json:"semanticCandidates"`
	SemanticSubmitted      uint64 `json:"semanticSubmitted"`
	PreSuppressed          uint64 `json:"preSuppressed"`
	Candidates             uint64 `json:"candidates"`
	Emitted                uint64 `json:"emitted"`
	VerificationSuppressed uint64 `json:"verificationSuppressed"`
	AuditRecords           uint64 `json:"auditRecords"`
	SemanticReconciled     bool   `json:"semanticReconciled"`
	Reconciled             bool   `json:"reconciled"`
}

const (
	ProofOutcomeEmitted           = "emitted"
	ProofOutcomeSuppressed        = "suppressed"
	ProofOutcomeStageVerification = "verification"
	ProofOutcomeStagePreClaim     = "pre-claim"
	ProofOutcomeStageLineage      = "lineage"
	ProofOutcomeStageDedupe       = "dedupe"
	ProofOutcomeStageReport       = "report"
)

type ERA200OriginKind string

const (
	ERA200OriginAssignment ERA200OriginKind = "assignment"
	ERA200OriginIncrement  ERA200OriginKind = "increment"
	ERA200OriginBuiltin    ERA200OriginKind = "builtin"
	ERA200OriginSummary    ERA200OriginKind = "summary"
	ERA200OriginJoin       ERA200OriginKind = "join/multiple"
	ERA200OriginExplicit   ERA200OriginKind = "explicit-transfer"
	ERA200OriginBranch     ERA200OriginKind = "branch"
	ERA200OriginNonReturn  ERA200OriginKind = "nonreturn"
	ERA200OriginFallback   ERA200OriginKind = "optional-fallback"
	ERA200OriginEmptyCase  ERA200OriginKind = "empty-case-range"
	ERA200OriginStructural ERA200OriginKind = "structural-ambiguity"
	ERA200OriginUnknown    ERA200OriginKind = "unknown"
)

type ERA200RegionCause string

const (
	ERA200CauseExplicitTransfer ERA200RegionCause = "explicit-transfer"
	ERA200CauseBranch           ERA200RegionCause = "branch"
	ERA200CauseNonReturning     ERA200RegionCause = "nonreturn"
	ERA200CauseOptionalFallback ERA200RegionCause = "optional-fallback"
	ERA200CauseEmptyCase        ERA200RegionCause = "empty-case-range"
	ERA200CauseMultiple         ERA200RegionCause = "multiple"
	ERA200CauseStructural       ERA200RegionCause = "structural-ambiguity"
	ERA200CauseUnknown          ERA200RegionCause = "unknown"
)

type ERA200AuditOrigin struct {
	Fact        string           `json:"fact"`
	Cause       ERA200OriginKind `json:"cause"`
	File        string           `json:"file"`
	Line        int              `json:"line"`
	Column      int              `json:"column"`
	TraceSHA256 string           `json:"traceSHA256,omitempty"`
	TraceNodes  int              `json:"traceNodes,omitempty"`
	TraceEdges  int              `json:"traceEdges,omitempty"`
}

type ERA200AuditRecord struct {
	File             string              `json:"file"`
	Function         string              `json:"function"`
	Line             int                 `json:"line"`
	Column           int                 `json:"column"`
	Variant          ERA200AuditKind     `json:"variant"`
	Result           string              `json:"result"`
	Cause            string              `json:"cause"`
	Expression       string              `json:"expression"`
	Dependencies     []string            `json:"dependencies"`
	Origins          []ERA200AuditOrigin `json:"origins"`
	RegionStatements int                 `json:"regionStatements"`
	RegionFirstLine  int                 `json:"regionFirstLine"`
	RegionLastLine   int                 `json:"regionLastLine"`
	ConditionLine    int                 `json:"conditionLine,omitempty"`
	Target           string              `json:"target,omitempty"`
	Actual           int                 `json:"actual"`
	Definition       string              `json:"definition,omitempty"`
	DefinitionSHA256 string              `json:"definitionSHA256,omitempty"`
	HelperEvidence   string              `json:"helperEvidence,omitempty"`
}
