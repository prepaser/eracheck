package flow

import (
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
)

type ERA200AuditKind = flowreport.ERA200AuditKind
type LineageSuppressionAuditRecord = flowreport.LineageSuppressionAuditRecord
type ProofOutcomeAuditRecord = flowreport.ProofOutcomeAuditRecord
type ProofOutcomeAuditSummary = flowreport.ProofOutcomeAuditSummary
type ERA200OriginKind = flowreport.ERA200OriginKind
type ERA200RegionCause = flowreport.ERA200RegionCause
type ERA200AuditOrigin = flowreport.ERA200AuditOrigin
type ERA200AuditRecord = flowreport.ERA200AuditRecord

const (
	ERA200AuditCondition           = flowreport.ERA200AuditCondition
	ERA200AuditRegion              = flowreport.ERA200AuditRegion
	ERA200AuditLiteralArgumentGate = flowreport.ERA200AuditLiteralArgumentGate
	ProofOutcomeEmitted            = flowreport.ProofOutcomeEmitted
	ProofOutcomeSuppressed         = flowreport.ProofOutcomeSuppressed
	ProofOutcomeStageVerification  = flowreport.ProofOutcomeStageVerification
	ProofOutcomeStagePreClaim      = flowreport.ProofOutcomeStagePreClaim
	ProofOutcomeStageLineage       = flowreport.ProofOutcomeStageLineage
	ProofOutcomeStageDedupe        = flowreport.ProofOutcomeStageDedupe
	ProofOutcomeStageReport        = flowreport.ProofOutcomeStageReport
	ERA200OriginAssignment         = flowreport.ERA200OriginAssignment
	ERA200OriginIncrement          = flowreport.ERA200OriginIncrement
	ERA200OriginBuiltin            = flowreport.ERA200OriginBuiltin
	ERA200OriginSummary            = flowreport.ERA200OriginSummary
	ERA200OriginJoin               = flowreport.ERA200OriginJoin
	ERA200OriginExplicit           = flowreport.ERA200OriginExplicit
	ERA200OriginBranch             = flowreport.ERA200OriginBranch
	ERA200OriginNonReturn          = flowreport.ERA200OriginNonReturn
	ERA200OriginFallback           = flowreport.ERA200OriginFallback
	ERA200OriginEmptyCase          = flowreport.ERA200OriginEmptyCase
	ERA200OriginStructural         = flowreport.ERA200OriginStructural
	ERA200OriginUnknown            = flowreport.ERA200OriginUnknown
	ERA200CauseExplicitTransfer    = flowreport.ERA200CauseExplicitTransfer
	ERA200CauseBranch              = flowreport.ERA200CauseBranch
	ERA200CauseNonReturning        = flowreport.ERA200CauseNonReturning
	ERA200CauseOptionalFallback    = flowreport.ERA200CauseOptionalFallback
	ERA200CauseEmptyCase           = flowreport.ERA200CauseEmptyCase
	ERA200CauseMultiple            = flowreport.ERA200CauseMultiple
	ERA200CauseStructural          = flowreport.ERA200CauseStructural
	ERA200CauseUnknown             = flowreport.ERA200CauseUnknown
)
