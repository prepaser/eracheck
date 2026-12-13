package integration

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestMethodCommandInvalidatesTypedResult(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nRESULT = 0\nMETHOD RAND:2\nIF RESULT\nPRINTL maybe\nENDIF\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA200" {
			t.Fatalf("METHOD writes RESULT or RESULTS: %+v", r.Diagnostics)
		}
	}
}

func TestAbstractShortCircuitSkipsProvablyUnevaluatedDivision(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM CONST ZERO = 0\n#DIM VALUE\nIF FLAG\nVALUE = 1\nELSE\nVALUE = 2\nENDIF\nIF VALUE || 1 / ZERO\nPRINTL live\nENDIF\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{})
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA146" {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestSIFGuardedTransfersDoNotFallThroughWhenTrue(t *testing.T) {
	d := t.TempDir()
	s := "@RETURN_TEST\nSIF 1\nRETURN\nPRINTL dead\n@GOTO_TEST\nSIF 1\nGOTO DONE\nPRINTL dead\n$DONE\nRETURN\n@BREAK_TEST\nDO\nSIF 1\nBREAK\nPRINTL dead\nLOOP\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	lines := []int{}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA200" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{4, 8, 15}; !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestSIFSkippedTransferUsesStructuredFallthrough(t *testing.T) {
	d := t.TempDir()
	s := "@VALUE(ARG)\n#FUNCTION\nIF ARG\nSIF FLAG\nRETURNF 1\nELSE\nRETURNF 0\nENDIF\nRETURNF 2\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA200" && diagnostic.Line == 9 {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestVariableZeroDivisionRespectsShortCircuit(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM USER_Z\nUSER_Z = 0\nIF 0 && 1 / USER_Z\nPRINTL dead\nENDIF\nIF 1 || 1 % USER_Z\nPRINTL live\nENDIF\nIF FLAG:0 && 1 / USER_Z\nPRINTL risky\nENDIF\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, r)
	count := 0
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA146" {
			count++
		}
	}
	if count != 0 {
		t.Fatalf("%+v", r.Diagnostics)
	}
	control := strings.Replace(s, "IF FLAG:0 &&", "IF 1 &&", 1)
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(control), 0644)
	r, err = Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, r, "ERA146")
	if !hasDiagnostic(r, "ERA146", 10) {
		t.Fatalf("executed division was not diagnosed: %+v", r.Diagnostics)
	}
}

func TestLiteralZeroDivisionChecksPrintVButNotRawPrint(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nPRINTV 1 / 0\nPRINTL 1 / 0\nPRINTSINGLEV 'value=, 1 % 0\nPRINT_ABL 1 / 0\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA146" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{2, 4, 5}; !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestAbstractDivisionChecksAllEvaluatedOperands(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
#DIM CONST ZERO = 0
#DIM USER_VALUES,1
USER_VALUES:0 = 1 / ZERO
RETURN
@USER_PRINT
#DIM CONST ZERO = 0
PRINTV 1 / ZERO
RETURN
@USER_CALL
#DIM CONST ZERO = 0
CALL TARGET, 1 / ZERO
RETURN
@TARGET(ARG)
RETURN
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[int]bool{}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA146" {
			seen[diagnostic.Line] = true
		}
	}
	if !seen[4] || !seen[8] || !seen[12] {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestInputCommandsInvalidateOnlyTheirResults(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nRESULT = 1\nKEEP = 1\nTINPUT 1000, 0, 0\nIF RESULT == 1\nPRINTL unknown\nENDIF\nIF KEEP\nPRINTL always\nENDIF\nRESULTS '= \"old\"\nTINPUTS 1000, \"\", 0\nIF RESULTS == \"old\"\nPRINTL unknown\nENDIF\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{})
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA200" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if !slices.Equal(lines, []int{8}) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestFormattedExpressionCallInvalidatesAbstractState(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nVALUE = 0\nPRINTFORM {MUTATE()}\nIF VALUE == 0\nPRINTL unknown\nENDIF\n@MUTATE\n#FUNCTION\nVALUE = 1\nRETURNF 0\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA200" && diagnostic.Line == 4 || diagnostic.Code == "ERA200" && diagnostic.Line == 5 {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestFunctionGlobalResultRequiresEveryReturnPath(t *testing.T) {
	analyze := func(t *testing.T, body string) Result {
		t.Helper()
		d := t.TempDir()
		mustWriteFile(t, filepath.Join(d, testGlobalFile), []byte("#DIM VALUE\n"), 0644)

		source := "@MAIN\nVALUE = 0\nCALL SET\nIF VALUE == 0\nPRINTL unreachable\nENDIF\n@SET\n" + body
		mustWriteFile(t, filepath.Join(d, testMainFile), []byte(source), 0644)

		result, err := Analyze(d)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	t.Run("uncertified global", func(t *testing.T) {
		result := analyze(t, "IF LOCAL\nVALUE = 1\nELSE\nVALUE = 2\nENDIF\nRETURN\n")
		if slices.ContainsFunc(result.Diagnostics, func(d Diagnostic) bool {
			return d.Code == "ERA200" && d.Line == 4
		}) {
			t.Fatalf("%+v", result.Diagnostics)
		}
	})
	t.Run("partially written", func(t *testing.T) {
		result := analyze(t, "IF LOCAL\nVALUE = 1\nENDIF\nRETURN\n")
		if slices.ContainsFunc(result.Diagnostics, func(d Diagnostic) bool {
			return d.Code == "ERA200" && (d.Line == 4 || d.Line == 5)
		}) {
			t.Fatalf("%+v", result.Diagnostics)
		}
	})
}

func TestFunctionRefPostStateConvergesAcrossRecursiveSCC(t *testing.T) {
	d := t.TempDir()
	source := `@MAIN
#DIM USER_X
CALL SET_A, USER_X
PRINTV 1 / (USER_X - 1)
@SET_A(USER_ARG)
#DIM REF USER_ARG
CALL SET_B, USER_ARG
USER_ARG = 1
RETURN
@SET_B(USER_ARG)
#DIM REF USER_ARG
IF LOCAL
CALL SET_A, USER_ARG
ENDIF
USER_ARG = 1
RETURN
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(source), 0644)

	result, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result, "ERA146")
	if !slices.ContainsFunc(result.Diagnostics, func(d Diagnostic) bool {
		return d.Code == "ERA146" && d.Line == 4
	}) {
		t.Fatalf("%+v", result.Diagnostics)
	}
}

func TestFunctionRefPostStateStaysSilentWhenPathIsUnknown(t *testing.T) {
	d := t.TempDir()
	source := `@MAIN
#DIM USER_X
CALL MAYBE_SET, USER_X
PRINTV 1 / (USER_X - 1)
@MAYBE_SET(USER_ARG)
#DIM REF USER_ARG
IF FLAG:0
USER_ARG = 1
ENDIF
RETURN
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(source), 0644)

	result, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	if slices.ContainsFunc(result.Diagnostics, func(d Diagnostic) bool {
		return d.Code == "ERA146" && d.Line == 4
	}) {
		t.Fatalf("%+v", result.Diagnostics)
	}
}

func TestRawFormCommandsSeparateTextFromInterpolation(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
REUSELASTLINE TEXT()
PUTFORM TEXT()
ENCODETOUNI TEXT()
STRLEN TEXT()
STRLENU TEXT()
STRLENFORM TEXT()
SETBGIMAGE TEXT()
PRINTFORM {TEXT()}
@TEXT
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA102" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{9}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestFormattedBuiltinCallsKeepArgumentChecks(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nPRINTFORM {ABS()}\nPRINTS TOSTR()\nPRINT_RECT ABS()\nPRINT_IMG TOSTR()\nPRINTL ABS()\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA178" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{2, 3, 4, 5}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestPureFormattedExpressionCallPreservesAbstractState(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM VALUE\nVALUE = 0\nPRINTFORM {PURE()}\nIF VALUE == 0\nPRINTL always\nENDIF\n@PURE\n#FUNCTION\nRETURNF 0\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{})
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA200" && diagnostic.Line == 5 {
			return
		}
	}
	t.Fatalf("%+v", r.Diagnostics)
}

func TestReturnSummaryRejectsConditionalCompilationAndNonReturningTransfer(t *testing.T) {
	d := t.TempDir()
	s := "@PP_VALUE\n#FUNCTION\n[IF_X]\nRETURNF 1\n[ENDIF]\n@TRANSFER_VALUE\n#FUNCTION\nTHROW stop\nRETURNF 1\n@MAIN\nIF PP_VALUE() == 1\nPRINTL maybe\nENDIF\nIF TRANSFER_VALUE() == 1\nPRINTL never returns\nENDIF\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, r)
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA200" && (diagnostic.Line == 11 || diagnostic.Line == 14) {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
	control := strings.Replace(s, "THROW stop", "RETURNF 1", 1)
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(control), 0644)
	r, err = Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, r)
	if !hasDiagnostic(r, "ERA200", 14) {
		t.Fatalf("constant-return control did not produce a condition diagnostic: %+v", r.Diagnostics)
	}
}

func TestPrintDataInvalidatesSelectionDestination(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nCHOICE = 0\nPRINTDATAL CHOICE\nDATALIST\nDATA first\nENDLIST\nDATALIST\nDATAFORM second\nENDLIST\nENDDATA\nIF CHOICE == 0\nPRINTL maybe\nENDIF\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA171" {
			t.Fatalf("valid DATA entry changed the structure stack: %+v", r.Diagnostics)
		}
		if diagnostic.Code == "ERA200" && diagnostic.Line == 11 {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestMutatingBuiltinsInvalidateTheirDestinations(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM VALUE\n#DIM OTHER\n#DIM BITS\nVALUE = 2\nOTHER = 1\nTIMES VALUE, 0.5\nIF VALUE == 2\nPRINTL unknown\nENDIF\nIF OTHER\nPRINTL always\nENDIF\nBITS = 1\nINVERTBIT BITS, 0\nIF BITS == 0\nPRINTL inverted\nENDIF\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[int]bool{}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA200" {
			seen[diagnostic.Line] = true
		}
	}
	if seen[8] || !seen[11] || !seen[16] {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestStrDataInvalidatesDestination(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nTEXT '= \"old\"\nSTRDATA TEXT\nDATA new\nENDDATA\nIF TEXT == \"old\"\nPRINTL unknown\nENDIF\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA200" && diagnostic.Line == 6 || diagnostic.Code == "ERA200" && diagnostic.Line == 7 {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestCFGReportsStructuralAndAbstractUnreachableReasons(t *testing.T) {
	d := t.TempDir()
	s := "@STRUCTURAL\nRETURN\nPRINTL never\n@ABSTRACT\n#DIM USER_X\nUSER_X = 0\nIF USER_X\nPRINTL never\nENDIF\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, r)
	want := "unreachable region contains 1 executable statements (lines 3-3) after explicit control flow or proven branch pruning"
	seen := false
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA200" && diagnostic.Line == 3 && diagnostic.Message == want {
			seen = true
		}
	}
	if !seen || !hasDiagnostic(r, "ERA200", 7) {
		t.Fatalf("missing structural or abstract reason in %+v", r.Diagnostics)
	}
}

func TestCFGAuthenticatesExactGroupMatchCondition(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nIF GROUPMATCH(1, 2, 3)\nPRINTL never\nENDIF\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0o644)

	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA200" && diagnostic.Line == 3 {
			return
		}
	}
	t.Fatalf("missing authenticated GROUPMATCH branch diagnostic in %+v", r.Diagnostics)
}

func TestProductionDiagnosticsUseOnlyDefiniteAbstractConclusions(t *testing.T) {
	d := t.TempDir()
	mustMkdir(t, filepath.Join(d, "CSV"), 0755)
	mustWriteFile(t, filepath.Join(d, "CSV", testVariableSizeFile), []byte("TARGET,100\n"), 0644)
	s := `@MAIN
#DIM ZERO
#DIM VALUE
ZERO = 0
VALUE = 10 / ZERO
RETURN
@USER_INDEX
#DIM INDEX
INDEX = 100
TARGET:INDEX = 1
RETURN
@USER_BRANCH
#DIM ZERO
#DIM VALUE
ZERO = 0
IF (VALUE != 0 || VALUE != 2) && FLAG:0
PRINTL maybe
ENDIF
IF ZERO
PRINTL derived-dead
ENDIF
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, diagnostic := range r.Diagnostics {
		seen[diagnostic.Code] = true
	}
	if !seen["ERA146"] || !seen["ERA138"] || era200Lines(r)[16] || !era200Lines(r)[19] {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestOpenWorldSuppressesMissingDerivedFormTarget(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIMS USER_TARGET\nUSER_TARGET '= \"MISSING\"\nCALLFORM %USER_TARGET%\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{World: "open"})
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA100" || diagnostic.Code == "ERA202" {
			t.Fatalf("abstract target must not become a static diagnostic: %+v", diagnostic)
		}
	}
}

func TestConservativeDiagnosticsKeepDirectFacts(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nCALL MISSING\nRETURN\nPRINTL dead\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{World: "closed"})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, diagnostic := range r.Diagnostics {
		seen[diagnostic.Code] = true
	}
	if !seen["ERA100"] || !seen["ERA200"] {
		t.Fatalf("direct diagnostics missing: %+v", r.Diagnostics)
	}
}

func TestSymbolWorldDefaultsFollowTargetKind(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, testMainFile)
	mustWriteFile(t, file, []byte("@MAIN\nCALL UserMissing\nTRYCALL USER_MISSING\nPRINTV USER_EXPR()\nRETURN\n"), 0644)
	for _, tt := range []struct {
		root, world string
		closed      bool
	}{
		{dir, "", true}, {file, "", false}, {dir, "open", false}, {file, "closed", true},
	} {
		r, err := AnalyzeWithOptions(tt.root, model.Config{World: tt.world})
		if err != nil {
			t.Fatal(err)
		}
		for i, code := range []string{"ERA100", "ERA202", "ERA177"} {
			if hasDiagnostic(r, code, i+2) != tt.closed {
				t.Fatalf("root=%q world=%q %s: %+v", tt.root, tt.world, code, r.Diagnostics)
			}
		}
	}
}

func TestFormattedExpressionCallDoesNotProduceUnusedDiagnostic(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nPRINTFORML %VALUE(1)%\n@VALUE(ARG)\n#FUNCTION\nRETURNF ARG\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA203" {
			t.Fatalf("formatted expressions are valid callers: %+v", r.Diagnostics)
		}
	}
}

func TestFunctionSignatureIsNotARecursiveCall(t *testing.T) {
	d := t.TempDir()
	s := "@VALUE(ARG)\n#FUNCTION\nRETURNF ARG\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA205" {
			t.Fatalf("a function signature is not a call: %+v", r.Diagnostics)
		}
	}
}

func TestCFGDoesNotPruneNegativeOrZeroBooleanRange(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nFOR LOCAL, -1, 1\nIF LOCAL\nPRINTL maybe\nENDIF\nNEXT\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA200" && diagnostic.Line >= 3 && diagnostic.Line <= 4 {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestCFGAnalyzesValuesResetOnEveryLoopIteration(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nFOR COUNT, 0, 3\nLOCAL = 0\nIF LOCAL\nPRINTL dead\nENDIF\nNEXT\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[int]bool{}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Line == 4 || diagnostic.Line == 5 {
			seen[diagnostic.Line] = seen[diagnostic.Line] || diagnostic.Code == "ERA200"
		}
	}
	if seen[4] || seen[5] {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestCFGDoesNotFreezeValueAcrossLoopIterations(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nLOCAL = 0\nREPEAT 2\nIF LOCAL == 0\nPRINTL first only\nENDIF\nLOCAL = 1\nREND\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA200" && diagnostic.Line >= 4 && diagnostic.Line <= 5 {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestCFGDoesNotFreezeConditionallyIncrementedLoopValue(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nLOCAL:1 = 0\nFOR LOCAL, 0, 10\nIF FLAG:0\nLOCAL:1++\nENDIF\nIF LOCAL:1 % 3 == 0 && LOCAL:1 != 0\nPRINTL maybe\nENDIF\nNEXT\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA200" && diagnostic.Line >= 7 && diagnostic.Line <= 8 {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestAbstractFlowTracksStringConstants(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIMS USER_NAME\nUSER_NAME '= \"ok\"\nIF USER_NAME == \"ok\"\nPRINTL live\nENDIF\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{})
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, r)
	for _, d := range r.Diagnostics {
		if d.Code == "ERA200" && d.Line == 4 {
			return
		}
	}
	t.Fatalf("%+v", r.Diagnostics)
}

func TestAbstractFlowUsesStringFunctionSummary(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nIF LABEL() == \"ok\"\nPRINTL live\nENDIF\n@LABEL\n#FUNCTIONS\nRETURNF \"ok\"\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range r.Diagnostics {
		if d.Code == "ERA200" && d.Line == 2 {
			return
		}
	}
	t.Fatalf("%+v", r.Diagnostics)
}

func TestAbstractFlowResolvesStringFormCall(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIMS USER_BASE\nUSER_BASE '= \"TASK_2\"\nCALLFORM %USER_BASE%\nPRINTV 1 / 0\nRETURN\n@TASK_2\nTHROW stop\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{Engine: testEngineEM, World: "open"})
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, r)
	if hasDiagnostic(r, "ERA146", 5) || !hasDiagnostic(r, "ERA200", 5) {
		t.Fatalf("resolved non-returning target left the caller tail reachable: %+v", r.Diagnostics)
	}
	control := strings.Replace(s, "@TASK_2\nTHROW stop\n", "", 1)
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(control), 0644)
	r, err = AnalyzeWithOptions(d, model.Config{Engine: testEngineEM, World: "open"})
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, r, "ERA146")
	if !hasDiagnostic(r, "ERA146", 5) {
		t.Fatalf("unknown target incorrectly removed caller tail: %+v", r.Diagnostics)
	}
}

func TestAbstractFlowReportsResolvedMissingFormCall(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIMS USER_TARGET\nUSER_TARGET '= \"MISSING\"\nCALLFORM %USER_TARGET%\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{World: "closed"})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range r.Diagnostics {
		if d.Code == "ERA100" && d.Line == 4 {
			return
		}
	}
	t.Fatalf("%+v", r.Diagnostics)
}

func TestStringFunctionSummaryAndUnresolvedFormCallInOpenWorld(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nCALLFORM %TARGET_NAME()%\nIF TARGET_NAME() == \"WORK\"\nPRINTL reached\nENDIF\nRETURN\n@TARGET_NAME\n#FUNCTIONS\nRETURNF \"WORK\"\n@WORK\nRETURN\n@OTHER\nRETURN\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{Engine: testEngineEM, World: "open"})
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, r)
	for _, d := range r.Diagnostics {
		if d.Code == "ERA100" || d.Code == "ERA204" {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
	if !hasDiagnostic(r, "ERA200", 3) {
		t.Fatalf("string summary did not produce a proven condition: %+v", r.Diagnostics)
	}
	control := strings.Replace(s, "RETURNF \"WORK\"", "RETURNF \"OTHER\"", 1)
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(control), 0644)
	r, err = AnalyzeWithOptions(d, model.Config{Engine: testEngineEM, World: "open"})
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, r)
	if !slices.ContainsFunc(r.Diagnostics, func(d Diagnostic) bool {
		return d.Code == "ERA200" && d.Line == 3 && strings.HasPrefix(d.Message, "condition is provably false")
	}) {
		t.Fatalf("changed string summary did not change the condition: %+v", r.Diagnostics)
	}
}

func TestAbstractFlowReportsResolvedMissingOptionalFormCall(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIMS USER_TARGET\nUSER_TARGET '= \"MISSING\"\nTRYCALLFORM %USER_TARGET%\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{World: "closed"})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range r.Diagnostics {
		if d.Code == "ERA202" && d.Line == 4 {
			return
		}
	}
	t.Fatalf("%+v", r.Diagnostics)
}
