package integration

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestSummaryReturnSkipsUnevaluatedEagerPrefixCalls(t *testing.T) {
	s := `@MAIN
X = WRAP()
PRINTL reached
@WRAP
#FUNCTION
RETURNF GCLEAR(-1, STOP())
@STOP
#FUNCTION
WHILE 1
WEND
RETURNF 0
`
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if hasDiagnostic(r, "ERA200", 3) {
		t.Fatalf("unevaluated eager-prefix call made PRINTL unreachable: %+v", r.Diagnostics)
	}
}

func TestAbstractFlowUsesLiteralFunctionSummary(t *testing.T) {
	s := "@MAIN\nIF CONST_FUNC() == 2\nPRINTL live\nENDIF\n@CONST_FUNC\n#FUNCTION\nRETURNF 2\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if !hasDiagnostic(r, "ERA200", 2) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestAbstractFlowUsesParameterReturnSummary(t *testing.T) {
	s := `@MAIN
#DIM VALUE
VALUE = 0
IF WRAP(VALUE) != 1
ENDIF
@IS_ZERO(ARG)
#FUNCTION
RETURNF ARG == 0
@WRAP(ARG)
#FUNCTION
RETURNF IS_ZERO(ARG)
`
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if !hasDiagnostic(r, "ERA200", 4) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestParameterReturnSummaryIgnoresUnusedUnknownActual(t *testing.T) {
	s := "@VALUE(USED, UNUSED)\n#FUNCTION\n#DIM USED\n#DIM UNUSED\nRETURNF USED + 1\n@MAIN\n#DIM UNKNOWN\nIF VALUE(0, UNKNOWN) == 1\nPRINTL proven\nENDIF\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if !hasDiagnostic(r, "ERA200", 8) {
		t.Fatalf("unused unknown actual blocked exact return: %+v", r.Diagnostics)
	}
}

func TestAbstractFlowRejectsImpureParameterSummary(t *testing.T) {
	s := `@MAIN
GLOBAL = 0
IF READ_GLOBAL(0)
ENDIF
@READ_GLOBAL(ARG)
#FUNCTION
RETURNF ARG + GLOBAL
`
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if hasDiagnostic(r, "ERA200", 3) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestAbstractFlowRejectsRecursiveParameterSummary(t *testing.T) {
	s := `@MAIN
IF LEFT(0)
ENDIF
@LEFT(ARG)
#FUNCTION
RETURNF RIGHT(ARG)
@RIGHT(ARG)
#FUNCTION
RETURNF LEFT(ARG)
`
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if hasDiagnostic(r, "ERA200", 2) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestAbstractFlowKeepsFunctionSummaryAcrossCall(t *testing.T) {
	s := "@MAIN\nCALL TOUCH\nIF CONST_FUNC() != 2\nPRINTL dead\nENDIF\n@TOUCH\n@CONST_FUNC\n#FUNCTION\nRETURNF 2\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	codes := map[string][]int{}
	for _, diagnostic := range r.Diagnostics {
		codes[diagnostic.Code] = append(codes[diagnostic.Code], diagnostic.Line)
	}
	if r.Warnings != 1 || !slices.Equal(codes["ERA200"], []int{3}) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestAbstractFlowKeepsParameterSummaryAcrossUnknownCall(t *testing.T) {
	s := "@MAIN\nCALL MISSING\nIF IDENTITY(2) != 2\nPRINTL dead\nENDIF\n@IDENTITY(ARG)\n#FUNCTION\nRETURNF ARG\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if !hasDiagnostic(r, "ERA200", 3) {
		t.Fatalf("pure parameter summary was invalidated: %+v", r.Diagnostics)
	}
}

func TestFunctionSummaryInvalidatesOnlyWrittenUnknownGlobal(t *testing.T) {
	s := "@MAIN\nUSER_Y = 1\nCALL WRITE_X\nIF USER_Y != 1\nPRINTL dead\nENDIF\n@WRITE_X\nUSER_X = 2\n"
	r := analyzeWithFile(t, testGlobalFile, "#DIM GLOBAL USER_X\n#DIM GLOBAL USER_Y\n", s, 0o644, Options{})
	assertNoUnexpectedErrors(t, r)
	if !summaryHasProvenFalseCondition(r, 4) {
		t.Fatalf("unrelated scalar fact was invalidated or proved with the wrong truth: %+v", r.Diagnostics)
	}
}

func TestAbstractFlowPropagatesPureFunctionAssignment(t *testing.T) {
	s := "@MAIN\n#DIM KEEP\n#DIM VALUE\nKEEP = 4\nVALUE = CONST_FUNC()\nIF KEEP == 4 && VALUE == 2\nPRINTL live\nENDIF\n@CONST_FUNC\n#FUNCTION\nRETURNF 2\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if !hasDiagnostic(r, "ERA200", 6) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestAbstractFlowPropagatesChainedPureFunctionAssignment(t *testing.T) {
	s := "@MAIN\nKEEP = 4\nVALUE = CHAINED()\nIF KEEP == 4 && VALUE == 3\nPRINTL live\nENDIF\n@CHAINED\n#FUNCTION\nRETURNF CONST_FUNC() + 1\n@CONST_FUNC\n#FUNCTION\nRETURNF ABS(-2)\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if !hasDiagnostic(r, "ERA200", 4) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestAbstractFlowPropagatesPureStringFunctionAssignment(t *testing.T) {
	s := "@MAIN\nKEEP = 4\nVALUE '= STRING_FUNC()\nIF KEEP == 4 && VALUE == \"ABC\"\nPRINTL live\nENDIF\n@STRING_FUNC\n#FUNCTIONS\nRETURNF TOUPPER(\"abc\")\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if !hasDiagnostic(r, "ERA200", 4) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestAbstractFlowInvalidatesImpureFunctionAssignment(t *testing.T) {
	s := "@MAIN\nKEEP = 4\nVALUE = IMPURE()\nIF KEEP == 4\nPRINTL maybe\nENDIF\n@IMPURE\n#FUNCTION\nGLOBAL = 9\nRETURNF 2\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if hasDiagnostic(r, "ERA200", 4) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestAbstractFlowPropagatesPureBuiltinAssignment(t *testing.T) {
	s := "@MAIN\n#DIM KEEP\n#DIMS USER_NAME\nKEEP = 4\nUSER_NAME '= TOSTR(2)\nIF KEEP == 4 && USER_NAME == \"2\"\nPRINTL live\nENDIF\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if !hasDiagnostic(r, "ERA200", 6) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestProductionCertifiesConstantArrayCondition(t *testing.T) {
	s := "@MAIN\n#DIM TABLE,2\nTABLE:0 = 2\nIF TABLE:0 == 2\nPRINTL live\nENDIF\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if !era200Lines(r)[4] {
		t.Fatalf("%+v", r.Diagnostics)
	}

}

func TestProductionCertifiesConstantStringArrayCondition(t *testing.T) {
	s := "@MAIN\n#DIMS TABLE,2\nTABLE:0 '= \"ok\"\nIF TABLE:0 == \"ok\"\nPRINTL live\nENDIF\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if !era200Lines(r)[4] {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestAbstractFlowInvalidatesAliasedArrayElements(t *testing.T) {
	s := "@MAIN\n#DIM TABLE,2\nTABLE:0 = 2\nTABLE:INDEX = 3\nIF TABLE:0 == 2\nPRINTL maybe\nENDIF\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if hasDiagnostic(r, "ERA200", 5) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestArrayBuiltinConditionDoesNotProveWrongOutcome(t *testing.T) {
	s := "@MAIN\n#DIM TABLE,2\nTABLE:0 = 2\nSETBIT TABLE:0,0\nTABLE:1 = 7\nSWAP TABLE:0,TABLE:1\nIF TABLE:0 == 7 && TABLE:1 == 3\nPRINTL live\nENDIF\nRESULT=0\nIF RESULT != 0\nPRINTL control\nENDIF\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	assertNoUnexpectedErrors(t, r)
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA200" && (diagnostic.Line == 8 || diagnostic.Line == 7 && diagnostic.Message != "condition is provably true from abstract data flow") {
			t.Fatalf("reachable array condition was rejected: %+v", r.Diagnostics)
		}
	}
	if !summaryHasProvenFalseCondition(r, 11) {
		t.Fatalf("straight-line control was not certified: %+v", r.Diagnostics)
	}
}

func TestAbstractFlowInvalidatesArrayAfterVARSET(t *testing.T) {
	s := "@MAIN\n#DIM TABLE,2\nTABLE:0 = 2\nVARSET TABLE:0,3\nIF TABLE:0 == 2\nPRINTL maybe\nENDIF\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if hasDiagnostic(r, "ERA200", 5) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestAbstractFlowRefinesArrayElement(t *testing.T) {
	s := "@MAIN\n#DIM TABLE,1\nIF FLAG:0\nTABLE:0 = 0\nELSE\nTABLE:0 = 1\nENDIF\nIF TABLE:0 != 0\nVALUE = 1 / TABLE:0\nENDIF\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if hasAnyDiagnostic(r, "ERA146") {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestProductionCertifiesMergedCondition(t *testing.T) {
	s := "@MAIN\n#DIM VALUE\nIF FLAG:0\nVALUE = 1\nELSE\nVALUE = 3\nENDIF\nIF VALUE < 4\nPRINTL live\nENDIF\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if !era200Lines(r)[8] {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestAbstractFlowDoesNotPruneProductionSelectCase(t *testing.T) {
	s := "@MAIN\n#DIM VALUE\nVALUE = 2\nSELECTCASE VALUE\nCASE 1\nPRINTL dead\nCASE 2\nPRINTL live\nENDSELECT\nRESULT=0\nIF RESULT != 0\nPRINTL control\nENDIF\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	assertNoUnexpectedErrors(t, r)
	if hasDiagnostic(r, "ERA200", 7) || hasDiagnostic(r, "ERA200", 8) {
		t.Fatalf("selected CASE was pruned: %+v", r.Diagnostics)
	}
	if !summaryHasProvenFalseCondition(r, 11) {
		t.Fatalf("post-CASE control was not certified: %+v", r.Diagnostics)
	}
}

func TestAbstractFlowDoesNotPruneProductionStringCase(t *testing.T) {
	s := "@MAIN\n#DIMS USER_NAME\nUSER_NAME '= \"SET\"\nSELECTCASE USER_NAME\nCASE \"SAVE\"\nPRINTL dead\nCASE \"SET\", \"FORCE\"\nPRINTL live\nENDSELECT\nRESULT=0\nIF RESULT != 0\nPRINTL control\nENDIF\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	assertNoUnexpectedErrors(t, r)
	if hasDiagnostic(r, "ERA200", 7) || hasDiagnostic(r, "ERA200", 8) {
		t.Fatalf("selected string CASE was pruned: %+v", r.Diagnostics)
	}
	if !summaryHasProvenFalseCondition(r, 11) {
		t.Fatalf("post-CASE control was not certified: %+v", r.Diagnostics)
	}
}

func TestLiteralSelectKeepsBranchesBeforeUnknownCase(t *testing.T) {
	s := "@MAIN\nSELECTCASE 1\nCASE UNKNOWN\nPRINTL maybe\nCASE 1\nPRINTL maybe_too\nENDSELECT\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	for _, d := range r.Diagnostics {
		if d.Code == "ERA200" && (d.Line == 4 || d.Line == 6) {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestAbstractFlowDoesNotPruneProductionCaseISRange(t *testing.T) {
	s := "@MAIN\n#DIM VALUE\nIF FLAG:0\nVALUE = 0\nELSE\nVALUE = 3\nENDIF\nSELECTCASE VALUE\nCASE IS > 5\nPRINTL dead\nCASE IS >= 0\nPRINTL live\nENDSELECT\nRESULT=0\nIF RESULT != 0\nPRINTL control\nENDIF\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	assertNoUnexpectedErrors(t, r)
	if hasDiagnostic(r, "ERA200", 11) || hasDiagnostic(r, "ERA200", 12) {
		t.Fatalf("reachable CASE range was pruned: %+v", r.Diagnostics)
	}
	if !summaryHasProvenFalseCondition(r, 15) {
		t.Fatalf("post-CASE control was not certified: %+v", r.Diagnostics)
	}
}

func TestProductionSuppressesJoinedLocalConstants(t *testing.T) {
	s := "@MAIN\n#DIM VALUE\n#DIM CONST USER_LIMIT = 2\nIF FLAG:0\nVALUE = USER_LIMIT\nELSE\nVALUE = USER_LIMIT\nENDIF\nIF VALUE == 2\nPRINTL live\nENDIF\nRESULT=0\nIF RESULT != 0\nPRINTL control\nENDIF\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	assertNoUnexpectedErrors(t, r)
	if hasDiagnostic(r, "ERA200", 9) || hasDiagnostic(r, "ERA200", 10) {
		t.Fatalf("joined condition crossed the precision boundary: %+v", r.Diagnostics)
	}
	if !summaryHasProvenFalseCondition(r, 13) {
		t.Fatalf("straight-line control was not certified: %+v", r.Diagnostics)
	}
}

func TestAbstractFlowPreservesValuesAcrossEffectFreeCalls(t *testing.T) {
	s := "@MAIN\n#DIM VALUE\nVALUE = 1\nCALL HOOK\nIF VALUE == 1\nPRINTL maybe\nENDIF\n@HOOK\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if !slices.ContainsFunc(r.Diagnostics, func(d Diagnostic) bool {
		return d.Code == "ERA200" && d.Line == 5
	}) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestAbstractFlowPreservesValuesAcrossReadOnlyBuiltin(t *testing.T) {
	s := "@MAIN\n#DIM VALUE\n#DIM OTHER\nVALUE = 1\nOTHER = GETTIME()\nIF VALUE == 1\nPRINTL live\nENDIF\n"
	r := analyzeSource(t, s, Options{})
	if !slices.ContainsFunc(r.Diagnostics, func(d Diagnostic) bool { return d.Code == "ERA200" && d.Line == 6 }) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestAbstractDiagnosticProofIncludesDependencies(t *testing.T) {
	s := "@MAIN\n#DIM VALUE\nVALUE = 1\nIF VALUE == 1\nPRINTL live\nENDIF\n"
	r := analyzeSource(t, s, model.Config{Proofs: true})
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code != "ERA200" {
			continue
		}
		if diagnostic.Proof == nil || diagnostic.Proof.Kind != "abstract-interpretation" ||
			!slices.Contains(diagnostic.Proof.Facts, "depends on VALUE") {
			t.Fatalf("%+v", diagnostic)
		}
		return
	}
	t.Fatalf("%+v", r.Diagnostics)
}

func TestAbstractFlowInvalidatesValuesAcrossMutatingBuiltin(t *testing.T) {
	s := "@MAIN\n#DIM VALUE\n#DIM OTHER\nVALUE = 1\nOTHER = SETVAR(\"VALUE\", 2)\nIF VALUE == 1\nPRINTL maybe\nENDIF\n"
	r := analyzeSource(t, s, Options{})
	if slices.ContainsFunc(r.Diagnostics, func(d Diagnostic) bool { return d.Code == "ERA200" && d.Line == 6 }) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestAbstractFlowPreservesUnrelatedValuesAfterInput(t *testing.T) {
	s := "@MAIN\n#DIM VALUE\nVALUE = 1\nINPUT\nIF VALUE == 1\nPRINTL maybe\nENDIF\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if !hasDiagnostic(r, "ERA200", 5) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestAbstractFlowRefinesTrueBranch(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nIF FLAG:0\nINDEX = 1\nELSE\nINDEX = 5\nENDIF\nIF INDEX < 3\nTARGET:INDEX = 1\nENDIF\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	mustMkdir(t, filepath.Join(d, "CSV"), 0755)
	mustWriteFile(t, filepath.Join(d, "CSV", testVariableSizeFile), []byte("TARGET,100\n"), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if hasDiagnostic(r, "ERA138", 8) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestAbstractFlowRefinesInequality(t *testing.T) {
	s := "@MAIN\nIF FLAG:0\nVALUE = 0\nELSE\nVALUE = 1\nENDIF\nIF VALUE != 0\nRESULT = 1 / VALUE\nENDIF\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if hasAnyDiagnostic(r, "ERA146") {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestAbstractFlowSuppressesPartlyValidLaterIndexRange(t *testing.T) {
	s := "@MAIN\n#DIM MATRIX,2,2\nIF FLAG:0\nINDEX = 0\nELSE\nINDEX = 2\nENDIF\nMATRIX:0:INDEX = 1\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if hasDiagnostic(r, "ERA138", 8) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestAbstractFlowSuppressesPartlyValidForIndexRange(t *testing.T) {
	s := "@MAIN\n#DIM TABLE,3\nFOR INDEX,0,4\nTABLE:(INDEX+0) = 1\nNEXT\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if hasDiagnostic(r, "ERA138", 4) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestSkippedProductionLoopKeepsFollowingStatementReachable(t *testing.T) {
	s := "@MAIN\n#DIM USER_START\nUSER_START = 3\nFOR I,USER_START,1\nPRINTL dead\nNEXT\nPRINTL live\nRESULT=0\nIF RESULT != 0\nPRINTL control\nENDIF\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	assertNoUnexpectedErrors(t, r)
	if hasDiagnostic(r, "ERA200", 7) {
		t.Fatalf("statement after skipped loop was pruned: %+v", r.Diagnostics)
	}
	if !summaryHasProvenFalseCondition(r, 9) {
		t.Fatalf("post-loop control was not certified: %+v", r.Diagnostics)
	}
}

func TestCFGSIFKeepsBypassState(t *testing.T) {
	s := "@MAIN\nSIF FLAG:0\nVALUE = 0\nIF VALUE == 0\nPRINTL maybe\nENDIF\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if hasDiagnostic(r, "ERA200", 4) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestProductionSuppressesJoinedBuiltinCommands(t *testing.T) {
	s := "@MAIN\n#DIM VALUE\nIF FLAG:0\nVARSET VALUE, 2\nELSE\nVARSET VALUE, 2\nENDIF\nIF VALUE == 2\nPRINTL live\nENDIF\nRESULT=0\nIF RESULT != 0\nPRINTL control\nENDIF\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	assertNoUnexpectedErrors(t, r)
	if hasDiagnostic(r, "ERA200", 8) || hasDiagnostic(r, "ERA200", 9) {
		t.Fatalf("joined built-in effect crossed the precision boundary: %+v", r.Diagnostics)
	}
	if !summaryHasProvenFalseCondition(r, 12) {
		t.Fatalf("straight-line control was not certified: %+v", r.Diagnostics)
	}
}

func TestAbstractFlowChecksDivisors(t *testing.T) {
	s := "@MAIN\n#DIM ZERO\n#DIM VALUE\n#DIM MAYBE\nZERO = 0\nVALUE = 10 / ZERO\nIF FLAG:0\nMAYBE = -1\nELSE\nMAYBE = 1\nENDIF\nVALUE = 10 / MAYBE\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	seen := map[string]bool{}
	for _, d := range r.Diagnostics {
		seen[d.Code] = true
	}
	if !seen["ERA146"] {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestAbstractFlowChecksDivisorsInCallArguments(t *testing.T) {
	s := "@MAIN\n#DIM CONST ZERO = 0\nVALUE = FUNC(1 / ZERO)\n@FUNC(ARG)\n#FUNCTION\nRETURNF ARG\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if !hasDiagnostic(r, "ERA146", 3) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestAbstractFlowSkipsUnselectedConditionalDivision(t *testing.T) {
	s := "@MAIN\n#DIM CONST ZERO = 0\nVALUE = 1 ? 2 # 1 / ZERO\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if hasAnyDiagnostic(r, "ERA146") {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestAbstractFlowSkipsShortCircuitedDivision(t *testing.T) {
	s := "@MAIN\n#DIM CONST ZERO = 0\nVALUE = 0 && 1 / ZERO\nVALUE = 1 || 1 / ZERO\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if hasAnyDiagnostic(r, "ERA146") {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestAbstractFlowSuppressesPartlyValidIndexRanges(t *testing.T) {
	d := t.TempDir()
	mustMkdir(t, filepath.Join(d, "CSV"), 0755)
	mustWriteFile(t, filepath.Join(d, "CSV", testVariableSizeFile), []byte("FLAG,100\n"), 0644)
	s := "@MAIN\nIF BRANCH:0\nINDEX = 0\nELSE\nINDEX = 2\nENDIF\nFLAG:INDEX = 0\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if hasDiagnostic(r, "ERA138", 7) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestAbstractFlowChecksIndexesThroughDivision(t *testing.T) {
	d := t.TempDir()
	mustMkdir(t, filepath.Join(d, "CSV"), 0755)
	mustWriteFile(t, filepath.Join(d, "CSV", testVariableSizeFile), []byte("TARGET,100\n"), 0644)
	s := "@MAIN\n#DIM VALUE\nIF FLAG:0\nVALUE = 200\nELSE\nVALUE = 202\nENDIF\nTARGET:VALUE / 2 = 1\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(r, "ERA138", 8) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestAbstractFlowSuppressesPartlyValidLocalIndexRanges(t *testing.T) {
	s := "@MAIN\n#LOCALSIZE 2\nIF BRANCH:0\nINDEX = 0\nELSE\nINDEX = 2\nENDIF\nLOCAL:INDEX = 0\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if hasDiagnostic(r, "ERA138", 8) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestCFGReportsOnlyProvablyDeadStatement(t *testing.T) {
	s := "@MAIN\nIF 0\nPRINTL dead\nENDIF\nIF FLAG:0\nRETURN\nPRINTL maybe\nENDIF\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if r.Warnings != 1 || r.Infos != 1 || r.Diagnostics[0].Code != "ERA217" || r.Diagnostics[0].Line != 3 || r.Diagnostics[1].Code != "ERA200" || r.Diagnostics[1].Line != 7 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestCFGConstantElseIfChain(t *testing.T) {
	s := "@MAIN\nIF 0\nPRINTL first\nELSEIF 0\nPRINTL second\nELSE\nPRINTL live\nENDIF\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if r.Warnings != 0 || r.Infos != 1 || r.Diagnostics[0].Code != "ERA217" || r.Diagnostics[0].Line != 3 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestCFGTracksSimpleAssignmentValues(t *testing.T) {
	s := "@MAIN\n#DIM VALUE\nVALUE = 0\nIF VALUE\nPRINTL first\nENDIF\nVALUE = 1\nIF VALUE\nELSE\nPRINTL second\nENDIF\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	seen := map[int]map[string]bool{}
	for _, diagnostic := range r.Diagnostics {
		if seen[diagnostic.Line] == nil {
			seen[diagnostic.Line] = map[string]bool{}
		}
		seen[diagnostic.Line][diagnostic.Code] = true
	}
	if r.Warnings != 2 || !seen[4]["ERA200"] || !seen[8]["ERA200"] || seen[5]["ERA200"] || seen[10]["ERA200"] {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestCFGSelectAndLoopTransfers(t *testing.T) {
	s := "@MAIN\nSELECTCASE 2\nCASE 1\nPRINTL first\nCASE 2\nPRINTL live\nCASEELSE\nPRINTL fallback\nENDSELECT\nREPEAT 1\nBREAK\nPRINTL after-break\nREND\nREPEAT 1\nCONTINUE\nPRINTL after-continue\nREND\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if r.Warnings != 5 {
		t.Fatalf("%+v", r.Diagnostics)
	}
	for _, line := range []int{4, 8, 12, 16} {
		found := false
		for _, d := range r.Diagnostics {
			found = found || d.Code == "ERA200" && d.Line == line
		}
		if !found {
			t.Fatalf("missing unreachable line %d: %+v", line, r.Diagnostics)
		}
	}
}

func TestCFGTracksBuiltinValueCommands(t *testing.T) {
	s := "@MAIN\nVARSET VALUE, 0\nSETBIT VALUE, 1\nIF VALUE == 2\nELSE\nPRINTL dead\nENDIF\nSWAP VALUE, OTHER\nIF VALUE\nPRINTL unknown\nENDIF\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	seen165, seen200 := false, false
	for _, diagnostic := range r.Diagnostics {
		seen165 = seen165 || diagnostic.Code == "ERA200" && diagnostic.Line == 4
		seen200 = seen200 || diagnostic.Code == "ERA200" && diagnostic.Line == 6
	}
	if r.Warnings != 1 || !seen165 || seen200 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestMethodCommandsInvalidateResultState(t *testing.T) {
	s := "@MAIN\nRESULT = 0\nFINDELEMENT FLAG, 1\nIF RESULT == 0\nENDIF\nRESULTS = \"old\"\nREPLACE \"old\", \"old\", \"new\"\nIF RESULTS == \"old\"\nENDIF\nLOCAL = 0\nARRAYMSORT LOCAL\nIF LOCAL == 0\nENDIF\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if hasAnyDiagnostic(r, "ERA200") {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestExpressionFunctionFallthrough(t *testing.T) {
	s := "@VALUE\n#FUNCTION\nIF FLAG:0\nRETURNF 1\nENDIF\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	for _, d := range r.Diagnostics {
		if d.Code == "ERA163" && d.Severity == Info {
			return
		}
	}
	t.Fatalf("%+v", r.Diagnostics)
}

func TestExpressionFunctionGuardedFinalReturnCanFallThrough(t *testing.T) {
	s := "@VALUE\n#FUNCTION\nSIF FLAG:0\nRETURNF 1\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA163" && diagnostic.Severity == Info {
			return
		}
	}
	t.Fatalf("%+v", r.Diagnostics)
}

func TestNonReturningExpressionFunctionHasNoImplicitReturn(t *testing.T) {
	r := analyzeMain(t, []byte("@FAIL\n#FUNCTION\nTHROW fail\n"), 0o644, Options{})
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA162" || diagnostic.Code == "ERA163" {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestExpressionFunctionEndingInSelectFallsThrough(t *testing.T) {
	s := "@VALUE\n#FUNCTION\nSELECTCASE ARG\nCASE 1\nPRINTL one\nENDSELECT\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if !hasAnyDiagnostic(r, "ERA162") {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestUnreachableReturnFDoesNotCountAsExplicitReturn(t *testing.T) {
	s := "@VALUE\n#FUNCTION\nGOTO END\nRETURNF 1\n$END\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	seen := map[string]int{}
	for _, diagnostic := range r.Diagnostics {
		seen[diagnostic.Code]++
	}
	if seen["ERA162"] != 1 || seen["ERA163"] != 0 || seen["ERA200"] != 1 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestExpressionFunctionSelectHasPartialImplicitReturn(t *testing.T) {
	s := "@VALUE\n#FUNCTION\nSELECTCASE ARG\nCASE 1\nRETURNF 1\nENDSELECT\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if !hasAnyDiagnostic(r, "ERA163") {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestExhaustiveSelectExpressionFunctionDoesNotFallThrough(t *testing.T) {
	s := "@VALUE\n#FUNCTION\nSELECTCASE ARG\nCASE 1\nRETURNF 1\nCASEELSE\nTHROW bad\nENDSELECT\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if hasAnyDiagnostic(r, "ERA163") {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestCFGMissingTryCallUsesFailurePath(t *testing.T) {
	s := "@MAIN\nTRYCCALL MAYBE\nCATCH\nRETURN\nENDCATCH\nPRINTL live\n"
	r := analyzeMain(t, []byte(s), 0o644, model.Config{World: "closed"})
	if r.Warnings != 1 || !slices.ContainsFunc(r.Diagnostics, func(d Diagnostic) bool {
		return d.Code == "ERA200" && d.Line == 6
	}) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestCFGOpenWorldKeepsUnknownTryCallPaths(t *testing.T) {
	s := "@MAIN\nTRYCCALL PROJECT_METHOD\nPRINTL success\nCATCH\nPRINTL fallback\nENDCATCH\nPRINTL live\n"
	r := analyzeMain(t, []byte(s), 0o644, model.Config{World: "open"})
	if r.Warnings != 0 {
		t.Fatalf("open profile cannot prove either path unreachable: %+v", r.Diagnostics)
	}
}

func TestCFGCatchRemainsReachableAfterSuccessReturn(t *testing.T) {
	s := "@MAIN(ARG)\nTRYCCALLFORM OPTIONAL_{ARG}\nRETURN\nCATCH\nPRINTL fallback\nENDCATCH\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if r.Warnings != 0 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestCFGKnownTryCallExcludesCatchPath(t *testing.T) {
	s := "@MAIN\nTRYCCALL PRESENT\nPRINTL success\nCATCH\nPRINTL dead\nENDCATCH\nPRINTL live\n@PRESENT\nRETURN\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if r.Warnings != 0 || r.Infos != 1 || r.Diagnostics[0].Code != "ERA220" || r.Diagnostics[0].Line != 5 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestCFGKnownTryTargetsReportInactiveFallback(t *testing.T) {
	tests := map[string]string{
		"goto": "@MAIN\nTRYCGOTO ALT\nCATCH\nPRINTL fallback\nENDCATCH\nRETURN\n$ALT\nRETURN\n",
		"jump": "@MAIN\nTRYCJUMP PRESENT\nCATCH\nPRINTL fallback\nENDCATCH\n@PRESENT\nRETURN\n",
	}
	for name, source := range tests {
		t.Run(name, func(t *testing.T) {
			result := analyzeMain(t, []byte(source), 0o644, Options{})
			if result.Warnings != 0 || result.Infos != 1 ||
				result.Diagnostics[0].Code != "ERA220" || result.Diagnostics[0].Line != 4 {
				t.Fatalf("%+v", result.Diagnostics)
			}
		})
	}
}

func TestCFGMissingTryCallExcludesSuccessPath(t *testing.T) {
	s := "@MAIN\nTRYCCALL MISSING\nPRINTL dead\nCATCH\nPRINTL fallback\nENDCATCH\nPRINTL live\n"
	r := analyzeMain(t, []byte(s), 0o644, model.Config{World: "closed"})
	if r.Warnings != 1 || !slices.ContainsFunc(r.Diagnostics, func(d Diagnostic) bool { return d.Code == "ERA200" && d.Line == 3 }) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestCFGConditionallyDefinedTryTargetKeepsBothPaths(t *testing.T) {
	s := "@MAIN\nTRYCCALL MAYBE\nPRINTL success\nCATCH\nPRINTL fallback\nENDCATCH\n[IF_DEBUG]\n@MAYBE\nRETURN\n[ENDIF]\n"
	r := analyzeMain(t, []byte(s), 0o644, model.Config{World: "open"})
	if r.Warnings != 0 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestCFGSIFGotoHasTargetAndFallthroughPaths(t *testing.T) {
	s := "@MAIN\nSIF FLAG:0\nGOTO ALT\nPRINTL direct\nRETURN\n$ALT\nPRINTL alternate\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if r.Warnings != 0 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestCFGDoesNotFreezeMutableValuesAcrossLoopIterations(t *testing.T) {
	s := "@MAIN\n#DIM TOTAL\nTOTAL = 0\nFOR LOCAL, 0, 10\nIF TOTAL >= 2\nPRINTL later iteration\nENDIF\nTOTAL ++\nNEXT\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if r.Warnings != 0 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestCFGSelectKeepsValuesAssignedByConditionalBranches(t *testing.T) {
	s := "@MAIN\nIF FLAG:0\nIF FLAG:1\nVALUE = -2\nELSEIF FLAG:2\nVALUE = 3\nELSE\nVALUE = 1\nENDIF\nELSE\nVALUE = 0\nENDIF\nSELECTCASE VALUE\nCASE -2\nPRINTL negative\nCASE 0\nPRINTL zero\nCASE 1\nPRINTL one\nCASE 3\nPRINTL three\nENDSELECT\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if r.Warnings != 0 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestCFGRestartPreservesLocalsAndReturnsToFunctionStart(t *testing.T) {
	s := "@MAIN\n#DIM PAGE\nSIF !PAGE\nPAGE = 1\nSELECTCASE PAGE\nCASE 1\nPRINTL first\nCASE 2\nPRINTL second\nENDSELECT\nPAGE ++\nSIF PAGE < 3\nRESTART\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if r.Warnings != 0 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestCFGConstantTrueReturningBranchMakesFollowingCodeUnreachable(t *testing.T) {
	s := "@MAIN\nIF 1\nRETURN\nENDIF\nPRINTL dead\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if r.Warnings != 1 || r.Diagnostics[0].Code != "ERA200" || r.Diagnostics[0].Line != 5 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestCFGDistinguishesNegativeOneFromUnknownConstant(t *testing.T) {
	s := "@MAIN\nSELECTCASE -1\nCASE -1\nPRINTL live\nCASE 0\nPRINTL dead\nENDSELECT\nIF -1\nPRINTL live\nELSE\nPRINTL dead\nENDIF\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if r.Warnings != 1 || r.Infos != 1 || r.Diagnostics[0].Code != "ERA200" || r.Diagnostics[0].Line != 6 || r.Diagnostics[1].Code != "ERA217" || r.Diagnostics[1].Line != 11 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestAbstractBooleanSubexpressionRemainsSilent(t *testing.T) {
	s := "@MAIN\nIF (VALUE != 0 || VALUE != 2) && FLAG:0\nPRINTL possible\nENDIF\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if len(r.Diagnostics) != 0 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestCFGConstantTrueLoopAndTransferDoNotGainExitEdges(t *testing.T) {
	s := "@MAIN\nWHILE 1\nRETURN\nWEND\nPRINTL dead\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if r.Warnings != 1 || r.Diagnostics[0].Code != "ERA200" || r.Diagnostics[0].Line != 5 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestCFGDoLoopRequiresBreakToReachFollowingCode(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, "dead.erb"), []byte("@DEAD\nDO\nPRINTL forever\nLOOP 1\nPRINTL dead\n"), 0644)
	mustWriteFile(t, filepath.Join(d, "live.erb"), []byte("@LIVE\nDO\nSIF FLAG:0\nBREAK\nPRINTL repeat\nLOOP FLAG:1\nPRINTL live\n"), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Warnings != 1 || r.Diagnostics[0].Code != "ERA200" || r.Diagnostics[0].Line != 5 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestNestedLoopCounterConflicts(t *testing.T) {
	tests := []struct {
		name   string
		body   string
		warned bool
	}{
		{"nested repeat", "REPEAT 2\nREPEAT 2\nREND\nREND", true},
		{"repeat in count zero for", "FOR COUNT:0, 0, 2\nREPEAT 2\nREND\nNEXT", true},
		{"count zero for in repeat", "REPEAT 2\nFOR COUNT:0, 0, 2\nNEXT\nREND", true},
		{"same count index", "FOR COUNT:1, 0, 2\nFOR COUNT:1, 0, 2\nNEXT\nNEXT", true},
		{"same constant count index", "#DIM CONST IDX = 1\nFOR COUNT:IDX, 0, 2\nFOR COUNT:IDX, 0, 2\nNEXT\nNEXT", true},
		{"different count index", "FOR COUNT:1, 0, 2\nFOR COUNT:2, 0, 2\nNEXT\nNEXT", false},
		{"dynamic count index", "FOR COUNT:I, 0, 2\nFOR COUNT:I, 0, 2\nNEXT\nNEXT", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := analyzeMain(t, []byte(testMainHeader+tt.body+"\n"), 0o644, Options{})
			got := slices.ContainsFunc(r.Diagnostics, func(d Diagnostic) bool { return d.Code == "ERA180" })
			if got != tt.warned {
				t.Fatalf("ERA180=%v: %+v", got, r.Diagnostics)
			}
		})
	}
}

func TestCFGDoesNotFreezeMutableValueAcrossBackwardGoto(t *testing.T) {
	s := "@MAIN\nVALUE = 0\n$LOOP\nIF VALUE\nPRINTL later pass\nELSE\nPRINTL first pass\nENDIF\nVALUE = 1\nSIF FLAG:0\nGOTO LOOP\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if r.Warnings != 0 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestCFGUnknownConditionalCompileBlockHasBothPaths(t *testing.T) {
	s := "@MAIN\n[IF_DEBUG]\nRETURN\n[ELSE]\nPRINTL alternative\n[ENDIF]\nPRINTL fallback\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if r.Warnings != 0 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestCFGEmptyCaseDoesNotFallThrough(t *testing.T) {
	s := "@MAIN\n#DIM USER_VALUE\nUSER_VALUE=1\nSELECTCASE USER_VALUE\nCASE 1\nCASE 2\nUSER_VALUE=0\nENDSELECT\nPRINTV 1/USER_VALUE\nRETURN\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	assertNoUnexpectedErrors(t, r)
	if hasDiagnostic(r, "ERA146", 9) || hasDiagnostic(r, "ERA200", 9) {
		t.Fatalf("empty CASE fell through or pruned the continuation: %+v", r.Diagnostics)
	}
	control := analyzeSource(t, strings.Replace(s, "ENDSELECT\n", "ENDSELECT\nUSER_VALUE=0\n", 1), model.Config{})
	assertNoUnexpectedErrors(t, control, "ERA146")
	if !hasDiagnostic(control, "ERA146", 10) {
		t.Fatalf("zero-divisor control was not diagnosed: %+v", control.Diagnostics)
	}
}

func TestCFGBeginTerminatesCurrentFunctionPath(t *testing.T) {
	s := "@MAIN\nIF FLAG:0\nBEGIN SHOP\nPRINTL dead\nENDIF\nPRINTL live\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if r.Warnings != 1 || r.Diagnostics[0].Code != "ERA200" || r.Diagnostics[0].Line != 4 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestCFGTryCJumpHasNoReturningSuccessPath(t *testing.T) {
	s := "@MAIN\nTRYCJUMP OPTIONAL\nCATCH\nRETURN\nENDCATCH\nPRINTL dead\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if r.Warnings != 1 || !slices.ContainsFunc(r.Diagnostics, func(d Diagnostic) bool { return d.Code == "ERA200" && d.Line == 6 }) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestCFGReturnFormTerminatesCurrentPath(t *testing.T) {
	s := "@MAIN\nRETURNFORM \"1\"\nPRINTL dead\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if r.Warnings != 1 || r.Diagnostics[0].Code != "ERA200" || r.Diagnostics[0].Line != 3 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestCFGLoadDataTerminatesCurrentPath(t *testing.T) {
	s := "@MAIN\nLOADDATA 0\nPRINTL dead\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if r.Warnings != 1 || r.Diagnostics[0].Code != "ERA200" || r.Diagnostics[0].Line != 3 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestCFGDynamicGotoReachesAnyLocalLabel(t *testing.T) {
	s := "@MAIN(ARGS:0)\nGOTOFORM %ARGS%\nPRINTL dead\n$A\nPRINTL live\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if r.Warnings != 1 || r.Diagnostics[0].Code != "ERA200" || r.Diagnostics[0].Line != 3 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestJumpFormIsResolvedAndTerminatesCurrentPath(t *testing.T) {
	s := "@MAIN\nJUMPFORM TARGET\nPRINTL dead\n@TARGET\nRETURN\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if r.Errors != 0 || r.Warnings != 1 || r.Diagnostics[0].Code != "ERA200" || r.Diagnostics[0].Line != 3 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestTryCJumpReportsMissingTargetAsOptional(t *testing.T) {
	s := "@MAIN\nTRYCJUMP MISSING\nCATCH\nRETURN\nENDCATCH\n"
	r := analyzeMain(t, []byte(s), 0o644, model.Config{World: "closed"})
	if r.Errors != 0 || r.Infos != 1 || r.Diagnostics[0].Code != "ERA202" || r.Diagnostics[0].Line != 2 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestTryGotoReportsMissingLabelAsOptional(t *testing.T) {
	s := "@MAIN\nTRYGOTO MISSING\nPRINTL live\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if r.Errors != 0 || r.Infos != 1 || r.Diagnostics[0].Code != "ERA206" || r.Diagnostics[0].Line != 2 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestGotoFormResolvesConstantLabel(t *testing.T) {
	s := "@MAIN\nGOTOFORM LIVE_{1}\n$LIVE_1\nRETURN\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if r.Errors != 0 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestCFGTryCGotoHasTargetAndCatchPathsOnly(t *testing.T) {
	s := "@MAIN\nTRYCGOTO ALT\nCATCH\nRETURN\nENDCATCH\nPRINTL dead\nRETURN\n$ALT\nPRINTL found\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if r.Warnings != 1 {
		t.Fatalf("%+v", r.Diagnostics)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code != "ERA200" || diagnostic.Line != 4 {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestTryListStructureAndCFG(t *testing.T) {
	s := "@MAIN\nTRYGOTOLIST\nFUNC ALT\nENDFUNC\nPRINTL fallback\nRETURN\n$ALT\nPRINTL found\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	if r.Errors != 0 || r.Warnings != 1 || len(r.Diagnostics) != 1 || r.Diagnostics[0].Code != "ERA200" || r.Diagnostics[0].Line != 5 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestTryListRejectsInvalidBodyAndUnclosedBlock(t *testing.T) {
	s := "@MAIN\nFUNC LOST\nTRYCALLLIST\nPRINTL invalid\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	seen := map[string]bool{}
	for _, diagnostic := range r.Diagnostics {
		seen[diagnostic.Code] = true
	}
	if !seen["ERA038"] || !seen["ERA023"] {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestTryGotoListRejectsFuncArgumentsAndSubnames(t *testing.T) {
	s := "@MAIN\nTRYGOTOLIST\nFUNC LABEL, 1\nFUNC LABEL[1]\nFUNC LABEL(1)\nFUNC LABEL_{ARG}\nFUNC [[LABEL]]\nENDFUNC\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	count := 0
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA046" {
			count++
		}
	}
	if r.Errors != 3 || count != 3 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestNoSkipBlockStructure(t *testing.T) {
	s := "@VALID\nNOSKIP\nPRINTL body\nENDNOSKIP\n@INVALID\nENDNOSKIP\nNOSKIP\nNOSKIP\n"
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	codes := map[string]int{}
	for _, diagnostic := range r.Diagnostics {
		codes[diagnostic.Code]++
	}
	if r.Errors != 3 || codes["ERA045"] != 2 || codes["ERA023"] != 1 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestTryListEntryReportsMissingOptionalTarget(t *testing.T) {
	s := "@MAIN\nTRYCALLLIST\nFUNC OPTIONAL_{1}\nENDFUNC\n"
	r := analyzeMain(t, []byte(s), 0o644, model.Config{World: "closed"})
	if r.Errors != 0 || r.Infos != 1 || r.Diagnostics[0].Code != "ERA202" || r.Diagnostics[0].Line != 3 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestCFGUsesPreprocessedActiveSource(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testMacrosFile), []byte("#DEFINE OFF 0\n"), 0644)
	s := "@MAIN\n[IF_DISABLED]\nRETURN\nPRINTL inactive\n[ENDIF]\nIF OFF\nPRINTL macro-dead\nENDIF\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{Defines: map[string]bool{}})
	if err != nil {
		t.Fatal(err)
	}
	if r.Warnings != 0 || r.Infos != 1 || r.Diagnostics[0].Code != "ERA217" || r.Diagnostics[0].Line != 7 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestForRangeIndexCheckRequiresSourceArrayEvidence(t *testing.T) {
	d := t.TempDir()
	mustMkdir(t, filepath.Join(d, "CSV"), 0755)
	mustWriteFile(t, filepath.Join(d, "CSV", testVariableSizeFile), []byte("FLAG,100\n"), 0644)
	s := "@MAIN\nFOR I, 0, 3\nFLAG:I = 0\nNEXT\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if hasAnyDiagnostic(r, "ERA164") {
		t.Fatalf("VariableSize without source evidence produced ERA164: %+v", r.Diagnostics)
	}
	if r.Warnings != 0 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestForRangeHonorsSIFContinueGuard(t *testing.T) {
	d := t.TempDir()
	mustMkdir(t, filepath.Join(d, "CSV"), 0755)
	mustWriteFile(t, filepath.Join(d, "CSV", testVariableSizeFile), []byte("FLAG,100\n"), 0644)
	s := "@MAIN\nFOR I, 1, 14\nSIF !INRANGE(I, 1, 4)\nCONTINUE\nFLAG:I = 0\nNEXT\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if hasAnyDiagnostic(r, "ERA164") {
		t.Fatalf("%+v", r.Diagnostics)
	}
}
