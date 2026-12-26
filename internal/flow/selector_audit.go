package flow

import (
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
)

type SelectorAuditRecord = flowreport.SelectorAuditRecord

const (
	SelectorAuditARG               = flowreport.SelectorAuditARG
	SelectorAuditTarget            = flowreport.SelectorAuditTarget
	SelectorAuditSameStatementCopy = flowreport.SelectorAuditSameStatementCopy
	SelectorAuditReachingWriteRead = flowreport.SelectorAuditReachingWriteRead
)
