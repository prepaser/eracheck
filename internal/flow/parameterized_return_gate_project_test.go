package flow

import (
	"path/filepath"
	"testing"
)

const parameterizedGateDiagnosticsFormat = "diagnostics = %#v"
const parameterizedGateAuditFormat = "audit = %#v"

func analyzeParameterizedReturnGateProject(t *testing.T, source string) *projectIR {
	t.Helper()
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o644)
	project, err := analyzeProject(root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	return project
}

func TestParameterizedReturnGateReportsDisabledRegion(t *testing.T) {
	project := analyzeParameterizedReturnGateProject(t, `@MAIN
IF CHECK(0) && TFLAG:0
PRINTL disabled
ENDIF
@CHECK(ARG = 100)
#FUNCTION
RETURNF ARG ? ARG # 0
`)
	summary := project.functionSummaries["CHECK"]
	if value, ok := summary.ParameterizedGate.EvaluateLiteralZero(); !ok || value != 0 {
		t.Fatalf("parameterized gate not certified: %#v", summary)
	}
	result := project.result.Public()
	if result.Warnings != 0 || result.Infos != 1 || len(result.Diagnostics) != 1 ||
		result.Diagnostics[0].Code != "ERA219" || result.Diagnostics[0].Line != 3 ||
		result.Diagnostics[0].Message != "certified literal-argument function gate disables a region of 1 executable statements (lines 3-3)" {
		t.Fatalf(parameterizedGateDiagnosticsFormat, result.Diagnostics)
	}
}

func TestParameterizedReturnGateUsesExternalPureHelper(t *testing.T) {
	project := analyzeParameterizedReturnGateProject(t, `@MAIN
IF CHECK(0) && TFLAG:0
PRINTL disabled
ENDIF
@PERCENT(ARG)
#FUNCTION
RETURNF (ARG - RAND:100) > 0
@CHECK(ARG = 100)
#FUNCTION
RETURNF PERCENT(ARG) ? ARG # 0
`)
	if summary := project.functionSummaries["PERCENT"]; summary.PureFunction.Name() == "" {
		t.Fatalf("PERCENT = %#v", summary)
	}
	if value, ok := project.functionSummaries["CHECK"].ParameterizedGate.EvaluateLiteralZero(); !ok || value != 0 {
		t.Fatalf("CHECK = %#v", project.functionSummaries["CHECK"])
	}
	result := project.result.Public()
	if result.Warnings != 0 || result.Infos != 1 || len(result.Diagnostics) != 1 ||
		result.Diagnostics[0].Code != "ERA219" || result.Diagnostics[0].Line != 3 {
		t.Fatalf(parameterizedGateDiagnosticsFormat, result.Diagnostics)
	}
}

func TestParameterizedReturnGateKeepsZeroArgumentGate(t *testing.T) {
	result := analyzeParameterizedReturnGateProject(t, `@MAIN
IF ZERO()
PRINTL zero gate
ENDIF
IF CHECK(0)
PRINTL parameterized gate
ENDIF
@ZERO
#FUNCTION
RETURNF 0
@CHECK(ARG = 100)
#FUNCTION
RETURNF ARG ? ARG # 0
`).result.Public()
	if result.Warnings != 0 || result.Infos != 2 || len(result.Diagnostics) != 2 ||
		result.Diagnostics[0].Code != "ERA219" || result.Diagnostics[1].Code != "ERA219" ||
		result.Diagnostics[0].Message == result.Diagnostics[1].Message {
		t.Fatalf(parameterizedGateDiagnosticsFormat, result.Diagnostics)
	}
}

func TestParameterizedReturnGateAcceptsLeftmostAndChain(t *testing.T) {
	result := analyzeParameterizedReturnGateProject(t, `@MAIN
IF CHECK(0) && TFLAG:0 && FLAG
PRINTL disabled
ENDIF
@CHECK(ARG = 100)
#FUNCTION
RETURNF ARG ? ARG # 0
`).result.Public()
	if result.Warnings != 0 || result.Infos != 1 || len(result.Diagnostics) != 1 || result.Diagnostics[0].Code != "ERA219" {
		t.Fatalf(parameterizedGateDiagnosticsFormat, result.Diagnostics)
	}
}

func TestParameterizedReturnGateReportsNestedDisabledRegion(t *testing.T) {
	result := analyzeParameterizedReturnGateProject(t, `@MAIN
IF CHECK(0)
IF CHECK(0)
PRINTL inner
ENDIF
PRINTL outer
ENDIF
@CHECK(ARG = 100)
#FUNCTION
RETURNF ARG ? ARG # 0
`).result.Public()
	if result.Warnings != 0 || result.Infos != 2 || len(result.Diagnostics) != 2 ||
		result.Diagnostics[0].Code != "ERA219" || result.Diagnostics[0].Line != 3 ||
		result.Diagnostics[1].Code != "ERA219" || result.Diagnostics[1].Line != 4 {
		t.Fatalf(parameterizedGateDiagnosticsFormat, result.Diagnostics)
	}
	if result.Diagnostics[0].Message != "certified literal-argument function gate disables a region of 3 executable statements (lines 3-6)" ||
		result.Diagnostics[1].Message != "certified literal-argument function gate disables a region of 1 executable statements (lines 4-4)" {
		t.Fatalf(parameterizedGateDiagnosticsFormat, result.Diagnostics)
	}
}

func TestParameterizedReturnGateReportsEmptyBodyCondition(t *testing.T) {
	result := analyzeParameterizedReturnGateProject(t, `@MAIN
IF CHECK(0)
ENDIF
@CHECK(ARG = 100)
#FUNCTION
RETURNF ARG ? ARG # 0
`).result.Public()
	if result.Warnings != 0 || result.Infos != 1 || len(result.Diagnostics) != 1 ||
		result.Diagnostics[0].Code != "ERA219" || result.Diagnostics[0].Line != 2 ||
		result.Diagnostics[0].Message != "certified literal-argument function condition is always false; its branch has no executable statements" {
		t.Fatalf(parameterizedGateDiagnosticsFormat, result.Diagnostics)
	}
}

func TestParameterizedReturnGateReportsEmptyNestedCondition(t *testing.T) {
	result := analyzeParameterizedReturnGateProject(t, `@MAIN
IF CHECK(0)
IF CHECK(0)
ENDIF
PRINTL outer
ENDIF
@CHECK(ARG = 100)
#FUNCTION
RETURNF ARG ? ARG # 0
`).result.Public()
	if result.Warnings != 0 || result.Infos != 2 || len(result.Diagnostics) != 2 ||
		result.Diagnostics[0].Code != "ERA219" || result.Diagnostics[0].Line != 3 ||
		result.Diagnostics[1].Code != "ERA219" || result.Diagnostics[1].Line != 3 {
		t.Fatalf(parameterizedGateDiagnosticsFormat, result.Diagnostics)
	}
	seenCondition, seenRegion := false, false
	for _, diagnostic := range result.Diagnostics {
		seenCondition = seenCondition || diagnostic.Message == "certified literal-argument function condition is always false; its branch has no executable statements"
		seenRegion = seenRegion || diagnostic.Message == "certified literal-argument function gate disables a region of 2 executable statements (lines 3-5)"
	}
	if !seenCondition || !seenRegion {
		t.Fatalf(parameterizedGateDiagnosticsFormat, result.Diagnostics)
	}
}

func TestParameterizedReturnGateRejectsAlternateNestedEntry(t *testing.T) {
	result := analyzeParameterizedReturnGateProject(t, `@MAIN
IF CHECK(0)
IF CHECK(0)
$ENTRY
PRINTL inner
ENDIF
ENDIF
GOTO ENTRY
@CHECK(ARG = 100)
#FUNCTION
RETURNF ARG ? ARG # 0
`).result.Public()
	if result.Warnings != 2 || result.Infos != 0 || len(result.Diagnostics) != 2 ||
		result.Diagnostics[0].Code != "ERA200" || result.Diagnostics[0].Line != 2 ||
		result.Diagnostics[1].Code != "ERA200" || result.Diagnostics[1].Line != 3 {
		t.Fatalf(parameterizedGateDiagnosticsFormat, result.Diagnostics)
	}
}

func TestParameterizedReturnGateDoesNotChangeUnrelatedNonReturn(t *testing.T) {
	result := analyzeParameterizedReturnGateProject(t, `@MAIN
IF CHECK(0)
PRINTL disabled
ENDIF
CALL STOP
PRINTL still unreachable
@PERCENT(ARG)
#FUNCTION
RETURNF (ARG - RAND:100) > 0
@CHECK(ARG = 100)
#FUNCTION
RETURNF PERCENT(ARG) ? ARG # 0
@STOP
QUIT
`).result.Public()
	if result.Warnings != 1 || result.Infos != 1 || len(result.Diagnostics) != 2 ||
		result.Diagnostics[0].Code != "ERA219" || result.Diagnostics[1].Code != "ERA200" ||
		result.Diagnostics[1].Line != 6 {
		t.Fatalf(parameterizedGateDiagnosticsFormat, result.Diagnostics)
	}
}

func TestParameterizedReturnGateRejectsUnsafeConditionShapes(t *testing.T) {
	for name, condition := range map[string]string{
		"nonzero":    "CHECK(1)",
		"multiple":   "CHECK(0, 0)",
		"expression": "CHECK(0+0)",
		"omitted":    "CHECK()",
		"right-hand": "FLAG && CHECK(0)",
		"or":         "CHECK(0) || FLAG",
		"negated":    "!CHECK(0)",
		"comparison": "CHECK(0) == 0",
		"ternary":    "CHECK(0) ? 1 # 0",
	} {
		t.Run(name, func(t *testing.T) {
			result := analyzeParameterizedReturnGateProject(t, "@MAIN\n#DIM FLAG\nFLAG = 1\nIF "+condition+"\nPRINTL disabled\nENDIF\n@CHECK(ARG = 100)\n#FUNCTION\nRETURNF ARG ? ARG # 0\n").result.Public()
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA219" {
					t.Fatalf("unexpected ERA219: %#v", result.Diagnostics)
				}
			}
		})
	}
}

func TestParameterizedReturnGateAuditRecord(t *testing.T) {
	_, audit := analyzeAuditFiles(t, map[string][]byte{testMainFile: []byte(`@MAIN
IF CHECK(0)
PRINTL disabled
ENDIF
@CHECK(ARG = 100)
#FUNCTION
RETURNF ARG ? ARG # 0
`)})
	if len(audit.ERA200) != 1 {
		t.Fatalf(parameterizedGateAuditFormat, audit.ERA200)
	}
	record := audit.ERA200[0]
	if record.Variant != ERA200AuditLiteralArgumentGate || record.Line != 3 || record.ConditionLine != 2 || record.RegionFirstLine != 3 ||
		record.RegionLastLine != 3 || record.Target != "CHECK" || record.Actual != 0 || record.Definition == "" ||
		len(record.DefinitionSHA256) != 64 || record.HelperEvidence == "" {
		t.Fatalf("record = %#v", record)
	}
}

func TestParameterizedReturnGateAuditRecordsNestedRegion(t *testing.T) {
	_, audit := analyzeAuditFiles(t, map[string][]byte{testMainFile: []byte(`@MAIN
IF CHECK(0)
IF CHECK(0)
PRINTL inner
ENDIF
PRINTL outer
ENDIF
@CHECK(ARG = 100)
#FUNCTION
RETURNF ARG ? ARG # 0
`)})
	if len(audit.ERA200) != 2 {
		t.Fatalf(parameterizedGateAuditFormat, audit.ERA200)
	}
	outer, nested := audit.ERA200[0], audit.ERA200[1]
	if outer.Variant != ERA200AuditLiteralArgumentGate || outer.Line != 3 || outer.ConditionLine != 2 ||
		outer.RegionFirstLine != 3 || outer.RegionLastLine != 6 || outer.RegionStatements != 3 ||
		nested.Variant != ERA200AuditLiteralArgumentGate || nested.Line != 4 || nested.ConditionLine != 3 ||
		nested.RegionFirstLine != 4 || nested.RegionLastLine != 4 || nested.RegionStatements != 1 {
		t.Fatalf(parameterizedGateAuditFormat, audit.ERA200)
	}
}

func TestParameterizedReturnGateAuditRecordsEmptyBodyCondition(t *testing.T) {
	_, audit := analyzeAuditFiles(t, map[string][]byte{testMainFile: []byte(`@MAIN
IF CHECK(0)
ENDIF
@CHECK(ARG = 100)
#FUNCTION
RETURNF ARG ? ARG # 0
`)})
	if len(audit.ERA200) != 1 {
		t.Fatalf(parameterizedGateAuditFormat, audit.ERA200)
	}
	record := audit.ERA200[0]
	if record.Variant != ERA200AuditLiteralArgumentGate || record.Line != 2 || record.ConditionLine != 2 ||
		record.RegionFirstLine != 2 || record.RegionLastLine != 2 || record.RegionStatements != 0 {
		t.Fatalf(parameterizedGateAuditFormat, audit.ERA200)
	}
}
