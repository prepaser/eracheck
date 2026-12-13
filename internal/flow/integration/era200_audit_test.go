package integration

import "testing"

func TestAnalysisAuditCollectsCharacterSelectorMismatch(t *testing.T) {
	result, audit := analyzeAllAudits(t, `@MAIN(ARG)
CFLAG:ARG:76 = 1
IF CFLAG:76
PRINTL mismatch
ENDIF
`)
	if len(audit.Selectors) != 1 {
		t.Fatalf("selectors = %#v, diagnostics = %#v", audit.Selectors, result.Diagnostics)
	}
	record := audit.Selectors[0]
	if record.Variable != "CFLAG" || record.Index != 76 || record.WriteSelector != SelectorAuditARG ||
		record.ReadSelector != SelectorAuditTarget || record.WriteLine != 2 || record.ReadLine != 3 {
		t.Fatalf("selector audit = %#v", record)
	}
}
func TestAnalysisAuditRecordsEmptyCaseSuppression(t *testing.T) {
	result, audit := analyzeAllAudits(t, "@MAIN\nSELECTCASE VALUE\nCASE 1\n; excluded\nCASE 1\nPRINTL live\nENDSELECT\n")
	if len(audit.Suppressions) != 1 {
		t.Fatalf("suppressions = %#v, diagnostics = %#v", audit.Suppressions, result.Diagnostics)
	}
	record := audit.Suppressions[0]
	if record.Code != "ERA133" || record.Reason != "empty-case-predecessor" || record.Line != 5 ||
		record.ContextLine != 3 || record.Shape != "duplicate" || len(record.SourceSHA256) != 64 {
		t.Fatalf("suppression = %#v", record)
	}
}
func TestERA200AuditRecordsAcceptedConditionOrigin(t *testing.T) {
	result, audit := analyzeERA200Audit(t, `@TOUCH
RETURN
@MAIN
#DIM USER_X
USER_X = 0
CALL TOUCH
IF USER_X
PRINTL impossible
ENDIF
`)
	assertNoUnexpectedErrors(t, result)
	if len(audit) != 1 || audit[0].Variant != ERA200AuditCondition || audit[0].Line != 7 ||
		audit[0].Result != "false" || len(audit[0].Origins) != 1 {
		t.Fatalf(auditDiagnosticsFailure, audit, result.Diagnostics)
	}
	origin := audit[0].Origins[0]
	if origin.Fact != "USER_X" || origin.Cause != ERA200OriginAssignment || origin.Line != 5 {
		t.Fatalf("origin = %#v", origin)
	}
}
func TestERA200AuditRecordsJoinedConditionOrigins(t *testing.T) {
	result, audit := analyzeERA200Audit(t, `@MAIN
#DIM VALUE
VALUE = 0
IF FLAG:0
VALUE = 1
ELSEIF FLAG:1
VALUE = 1
ELSE
VALUE = 1
ENDIF
IF VALUE != 1
PRINTL impossible
ENDIF
`)
	if len(audit) != 1 || audit[0].Variant != ERA200AuditCondition ||
		audit[0].Cause != string(ERA200OriginJoin) || len(audit[0].Origins) != 3 {
		t.Fatalf(auditDiagnosticsFailure, audit, result.Diagnostics)
	}
	for index, line := range []int{5, 7, 9} {
		origin := audit[0].Origins[index]
		if origin.Fact != "VALUE" || origin.Cause != ERA200OriginAssignment || origin.Line != line {
			t.Fatalf("origin %d = %#v", index, origin)
		}
	}
}
func TestERA200AuditRecordsArrayConditionOrigin(t *testing.T) {
	source := `@MAIN
#DIM TABLE,2
TABLE:0 = 2
TABLE:1 = 3
IF TABLE:0 != 2
PRINTL impossible
ENDIF
`
	result, audit := analyzeERA200Audit(t, source)
	if len(audit) != 1 || audit[0].Variant != ERA200AuditCondition ||
		audit[0].Cause != string(ERA200OriginAssignment) || len(audit[0].Origins) != 1 {
		t.Fatalf(auditDiagnosticsFailure, audit, result.Diagnostics)
	}
	origin := audit[0].Origins[0]
	if origin.Fact != "$ARRAY:TABLE:0" || origin.Cause != ERA200OriginAssignment || origin.Line != 3 ||
		len(origin.TraceSHA256) != 64 || origin.TraceNodes == 0 {
		t.Fatalf("origin = %#v", origin)
	}
	_, repeated := analyzeERA200Audit(t, source)
	if len(repeated) != 1 || repeated[0].Origins[0].TraceSHA256 != origin.TraceSHA256 {
		t.Fatalf("non-deterministic trace digest: %#v", repeated)
	}
}
func TestERA200AuditUsesEvaluatedElseIfPredecessor(t *testing.T) {
	result, audit := analyzeERA200Audit(t, `@MAIN
FLAG:13 = 0
IF FLAG:4 == 4
FLAG:13 = 1024
ELSEIF FLAG:13 & 1024
PRINTL impossible
ENDIF
`)
	if len(audit) != 1 || len(audit[0].Origins) != 1 {
		t.Fatalf(auditDiagnosticsFailure, audit, result.Diagnostics)
	}
	origin := audit[0].Origins[0]
	if origin.Fact != "$ARRAY:FLAG:13" || origin.Line != 2 {
		t.Fatalf("origin = %#v; audit = %#v", origin, audit)
	}
}
func TestERA200AuditAuthenticatesSummaryOrigin(t *testing.T) {
	result, audit := analyzeERA200Audit(t, `@ONE
#FUNCTION
RETURNF 1 + 0
@MAIN
IF ONE() == 0
PRINTL impossible
ENDIF
`)
	if len(audit) != 1 || audit[0].Variant != ERA200AuditCondition || audit[0].Cause != string(ERA200OriginSummary) {
		t.Fatalf(auditDiagnosticsFailure, audit, result.Diagnostics)
	}
	record := audit[0]
	if record.Target != "ONE" || record.Definition == "" || len(record.DefinitionSHA256) != 64 {
		t.Fatalf("summary evidence = %#v", record)
	}
}
func TestERA200AuditClassifiesGenericRegions(t *testing.T) {
	_, audit := analyzeERA200Audit(t, `@STOP
QUIT
@EXPLICIT
RETURN
PRINTL explicit
@NONRETURN
CALL STOP
PRINTL nonreturn
`)
	if len(audit) != 2 {
		t.Fatalf("audit = %#v", audit)
	}
	if audit[0].Variant != ERA200AuditRegion || audit[0].Cause != string(ERA200CauseExplicitTransfer) ||
		audit[0].Line != 5 || audit[0].Origins[0].Line != 4 ||
		audit[0].Origins[0].Cause != ERA200OriginExplicit {
		t.Fatalf("explicit audit = %#v", audit[0])
	}
	if audit[1].Variant != ERA200AuditRegion || audit[1].Cause != string(ERA200CauseNonReturning) ||
		audit[1].Line != 8 || audit[1].Origins[0].Line != 7 ||
		audit[1].Origins[0].Cause != ERA200OriginNonReturn {
		t.Fatalf("nonreturn audit = %#v", audit[1])
	}
}
func TestERA200AuditExcludesIntentionalDisabledRegions(t *testing.T) {
	result, audit := analyzeERA200Audit(t, `@MAIN
IF 0
PRINTL disabled
ENDIF
`)
	if len(audit) != 0 {
		t.Fatalf("audit = %#v", audit)
	}
	if len(result.Diagnostics) != 1 || result.Diagnostics[0].Code != "ERA217" {
		t.Fatalf("diagnostics = %#v", result.Diagnostics)
	}
}
