package integration

import (
	"testing"

	"github.com/prepaser/eracheck/internal/analyzer"
)

const selectorAuditRecordsFormat = "records = %#v"

func collectSelectorAuditFixture(t *testing.T, source string) []analyzer.SelectorAuditRecord {
	_, audit := analyzeAllAudits(t, source)
	return audit.Selectors
}

func TestSelectorAuditCollectsARGTargetMismatches(t *testing.T) {
	records := collectSelectorAuditFixture(t, `@MAIN
CFLAG:ARG:76 = 1
LOCAL = CFLAG:76
CFLAG:77 = 1
LOCAL = CFLAG:ARG:77
`)
	if len(records) != 2 {
		t.Fatalf(selectorAuditRecordsFormat, records)
	}
	first, second := records[0], records[1]
	if first.Function != "MAIN" || first.Variable != "CFLAG" || first.Index != 76 ||
		first.WriteLine != 2 || first.ReadLine != 3 || first.WriteSelector != SelectorAuditARG ||
		first.ReadSelector != SelectorAuditTarget || first.WriteExpression != "CFLAG:ARG:76" ||
		first.ReadExpression != "CFLAG:76" || first.Shape != SelectorAuditReachingWriteRead {
		t.Fatalf("first record = %#v", first)
	}
	if second.Index != 77 || second.WriteLine != 4 || second.ReadLine != 5 ||
		second.WriteSelector != SelectorAuditTarget || second.ReadSelector != SelectorAuditARG ||
		second.Shape != SelectorAuditReachingWriteRead {
		t.Fatalf("second record = %#v", second)
	}
}
func TestSelectorAuditClassifiesExplicitCrossCharacterCopy(t *testing.T) {
	records := collectSelectorAuditFixture(t, `@MAIN
CFLAG:76 = CFLAG:ARG:76
`)
	if len(records) != 1 || records[0].Shape != SelectorAuditSameStatementCopy {
		t.Fatalf(selectorAuditRecordsFormat, records)
	}
}
func TestSelectorAuditRequiresSameLiteralSlotAndDifferentSelector(t *testing.T) {
	records := collectSelectorAuditFixture(t, `@MAIN
CFLAG:ARG:76 = 1
LOCAL = CFLAG:ARG:76
LOCAL = CFLAG:77
CFLAG:76 = 2
LOCAL = CFLAG:76
`)
	if len(records) != 0 {
		t.Fatalf(selectorAuditRecordsFormat, records)
	}
}
func TestSelectorAuditDropsStateAtControlFlowJoin(t *testing.T) {
	records := collectSelectorAuditFixture(t, `@MAIN
CFLAG:ARG:76 = 1
IF LOCAL
PRINTL branch
ENDIF
LOCAL = CFLAG:76
`)
	if len(records) != 0 {
		t.Fatalf(selectorAuditRecordsFormat, records)
	}
}
func TestSelectorAuditDropsStateAtCallsAndDynamicWrites(t *testing.T) {
	records := collectSelectorAuditFixture(t, `@TOUCH
RETURN
@MAIN
CFLAG:ARG:76 = 1
CALL TOUCH
LOCAL = CFLAG:76
CFLAG:ARG:77 = 1
CFLAG:ARG:LOCAL = 2
LOCAL = CFLAG:77
`)
	if len(records) != 0 {
		t.Fatalf(selectorAuditRecordsFormat, records)
	}
}
func TestSelectorAuditIgnoresDynamicAndUnreachableReads(t *testing.T) {
	records := collectSelectorAuditFixture(t, `@MAIN
CFLAG:ARG:76 = 1
LOCAL = CFLAG:LOCAL
RETURN
LOCAL = CFLAG:76
`)
	if len(records) != 0 {
		t.Fatalf(selectorAuditRecordsFormat, records)
	}
}
func TestSelectorAuditDropsLoopCarriedState(t *testing.T) {
	records := collectSelectorAuditFixture(t, `@MAIN
CFLAG:ARG:76 = 1
WHILE LOCAL
PRINTL loop
WEND
LOCAL = CFLAG:76
`)
	if len(records) != 0 {
		t.Fatalf(selectorAuditRecordsFormat, records)
	}
}
