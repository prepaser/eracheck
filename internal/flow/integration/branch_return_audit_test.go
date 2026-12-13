package integration

import "testing"

func TestBranchReturnAuditIncludesSummaryOrigin(t *testing.T) {
	result, audit := analyzeERA200Audit(t, `@PICK_VALUE(ARG)
#FUNCTION
IF ARG == 0
RETURNF 1
ELSE
RETURNF 2
ENDIF
@MAIN
#DIM VALUE
VALUE = 0
IF PICK_VALUE(VALUE) != 1
PRINTL unreachable
ENDIF
`)
	if len(result.Diagnostics) != 1 || result.Diagnostics[0].Code != "ERA200" || len(audit) != 1 {
		t.Fatalf("diagnostics=%#v audit=%#v", result.Diagnostics, audit)
	}
	record := audit[0]
	if record.Target != "PICK_VALUE" || record.Cause != "join/multiple" ||
		len(record.Origins) != 2 || record.Origins[0].Cause != ERA200OriginSummary ||
		record.Origins[1].Fact != "VALUE" || record.Origins[1].Cause != ERA200OriginAssignment || record.Origins[1].Line != 10 ||
		record.Definition == "" || len(record.DefinitionSHA256) != 64 {
		t.Fatalf("audit=%#v", record)
	}
}

func TestBranchReturnAuditRejectsUnknownActualAfterCall(t *testing.T) {
	result, audit := analyzeERA200Audit(t, `@PICK_VALUE(ARG)
#FUNCTION
IF ARG == 0
RETURNF 1
ELSE
RETURNF 2
ENDIF
@MAIN
#DIM VALUE
VALUE = 0
CALL UNKNOWN
IF PICK_VALUE(VALUE) != 1
PRINTL maybe
ENDIF
`)
	if len(audit) != 0 {
		t.Fatalf("unknown actual produced audit=%#v diagnostics=%#v", audit, result.Diagnostics)
	}
}
