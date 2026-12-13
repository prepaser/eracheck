package integration

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestForRangeChecksLocalIndexes(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#LOCALSIZE 2\nFOR I, 0, 3\nLOCAL:I = 0\nNEXT\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Warnings != 1 || r.Diagnostics[0].Code != "ERA164" {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestForRangeChecksDefaultOneElementDimension(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM VALUE\nFOR I, 0, 2\nVALUE:I = 0\nNEXT\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range r.Diagnostics {
		if d.Code == "ERA164" {
			return
		}
	}
	t.Fatalf("%+v", r.Diagnostics)
}

func TestUnknownConstantDimensionDoesNotClaimOneElement(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM VALUES, PROJECT_SIZE\nFOR I, 0, 20\nVALUES:I = 0\nNEXT\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range r.Diagnostics {
		if d.Code == "ERA138" || d.Code == "ERA164" {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestForRangeRespectsStep(t *testing.T) {
	for _, test := range []struct {
		step string
		want bool
	}{{"3", false}, {"1", true}} {
		source := "@MAIN\n#DIM USER_ARRAY,4\n#DIM DYNAMIC USER_I\nFOR USER_I,0,5," + test.step + "\nUSER_ARRAY:USER_I=0\nNEXT\n"
		result := analyzeSource(t, source, model.Config{Engine: testEngineEM})
		assertNoUnexpectedErrors(t, result, "ERA164")
		if got := hasDiagnostic(result, "ERA164", 5); got != test.want {
			t.Fatalf("step %s: ERA164=%v, want %v: %+v", test.step, got, test.want, result.Diagnostics)
		}
	}
}

func TestCFGTracksCompoundAssignments(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM VALUE\nVALUE = 1\nVALUE += 1\nIF VALUE == 2\nELSE\nPRINTL dead\nENDIF\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{})
	if err != nil {
		t.Fatal(err)
	}
	seen165, seen200 := false, false
	for _, diagnostic := range r.Diagnostics {
		seen165 = seen165 || diagnostic.Code == "ERA200" && diagnostic.Line == 5
		seen200 = seen200 || diagnostic.Code == "ERA200" && diagnostic.Line == 7
	}
	if r.Warnings != 1 || !seen165 || seen200 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestExecutableStatementOutsideFunction(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte("PRINTL invalid\n"), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Errors != 1 || r.Diagnostics[0].Code != "ERA037" {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestReturnTypeChecksLocalValues(t *testing.T) {
	d := t.TempDir()
	s := "@NUMBER\n#DIM TEXT\n#DIMS WORD\n#FUNCTION\nRETURNF WORD\n@STRING\n#DIM VALUE\n#FUNCTIONS\nRETURNF VALUE\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Warnings != 2 {
		t.Fatalf("%+v", r.Diagnostics)
	}
	for _, d := range r.Diagnostics {
		if d.Severity == Warn && d.Code != "ERA149" {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestLocalTypeChecksLocalValues(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM NUMBER\n#DIMS TEXT\nNUMBER = TEXT\nTEXT = NUMBER\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Warnings != 1 {
		t.Fatalf("%+v", r.Diagnostics)
	}
	for _, d := range r.Diagnostics {
		if d.Code != "ERA148" {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestCallTypeChecksLocalValues(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM NUMBER\n#DIMS TEXT\nCALL TARGET, TEXT, NUMBER\n@TARGET(ARG,ARGS)\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Warnings != 2 {
		t.Fatalf("%+v", r.Diagnostics)
	}
	for _, d := range r.Diagnostics {
		if d.Code != "ERA154" {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestBuiltinReturnTypes(t *testing.T) {
	source := "@MAIN\n#DIM USER_N\n#DIMS USER_S\nUSER_N = TOSTR(1)\nUSER_S '= ABS(1)\nCALL TARGET,TOSTR(1),ABS(1)\n@TARGET(ARG,ARGS)\n@NUMBER\n#FUNCTION\nRETURNF TOSTR(1)\n@STRING\n#FUNCTIONS\nRETURNF ABS(1)\n"
	result := analyzeSource(t, source, model.Config{})
	assertNoUnexpectedErrors(t, result)
	for _, want := range []struct {
		code string
		line int
	}{{"ERA148", 4}, {"ERA148", 5}, {"ERA154", 6}, {"ERA149", 10}, {"ERA149", 13}} {
		if !hasDiagnostic(result, want.code, want.line) {
			t.Fatalf("missing %s on line %d: %+v", want.code, want.line, result.Diagnostics)
		}
	}
	count := 0
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA154" && diagnostic.Line == 6 {
			count++
		}
	}
	if count != 2 || result.Warnings != 6 {
		t.Fatalf("return type diagnostics: %+v", result.Diagnostics)
	}
}

func TestConditionalBuiltinReturnTypes(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nCALL TARGET,DT_CELL_GETS(\"t\", 0, \"c\"),DT_CELL_GET(\"t\", 0, \"c\")\n@TARGET(ARG,ARGS)\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	if r.Warnings != 2 {
		t.Fatalf("%+v", r.Diagnostics)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code != "ERA154" {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestUserFunctionReturnTypes(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM VALUE\nCALL TARGET,STRING_VALUE(),NUMBER_VALUE()\nVALUE = ABS(STRING_VALUE())\n@TARGET(ARG,ARGS)\n@STRING_VALUE\n#FUNCTIONS\nRETURNF \"x\"\n@NUMBER_VALUE\n#FUNCTION\nRETURNF 1\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, diagnostic := range r.Diagnostics {
		seen[diagnostic.Code]++
	}
	if r.Errors != 1 || r.Warnings != 2 || seen["ERA154"] != 2 || seen["ERA178"] != 1 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestExpressionCallRejectsCommandFunction(t *testing.T) {
	d := t.TempDir()
	s := "@VALUE\n#FUNCTION\nRETURNF COMMAND()\n@COMMAND\nRETURN\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Errors != 1 || !slices.ContainsFunc(r.Diagnostics, func(d Diagnostic) bool { return d.Code == "ERA102" }) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestExpressionCallArguments(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIMS TEXT\n#FUNCTION\nRETURNF VALUE(TEXT, 1, 2)\n@VALUE(ARG,ARGS)\n#FUNCTION\nRETURNF 0\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Warnings != 3 {
		t.Fatalf("%+v", r.Diagnostics)
	}
	seen := map[string]int{}
	for _, d := range r.Diagnostics {
		seen[d.Code]++
	}
	if seen["ERA139"] != 1 || seen["ERA154"] != 2 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestElseIfDefaultsMissingExpressionToZero(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nIF 0\nELSEIF\nENDIF\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Errors != 0 || r.Warnings != 1 || r.Diagnostics[0].Code != "ERA184" {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestMissingSIFExpressionUsesZero(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nSIF\nPRINTL skipped\nPRINTL live\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string]int{}
	for _, diagnostic := range r.Diagnostics {
		codes[diagnostic.Code]++
	}
	if codes["ERA184"] != 1 || codes["ERA153"] != 1 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestCaseIsRequiresComparatorAndExpression(t *testing.T) {
	result := analyzeSource(t, "@MAIN\nSELECTCASE 1\nCASE IS\nCASE IS LIKE 1\nENDSELECT\n", model.Config{})
	if result.Errors != 2 || !hasDiagnostic(result, "ERA156", 3) || !hasDiagnostic(result, "ERA156", 4) {
		t.Fatalf("CASE IS diagnostics: %+v", result.Diagnostics)
	}
}

func TestForRequiresVariableTarget(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte("@MAIN\nFOR 1, 0, 2\nNEXT\n"), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Errors != 1 || r.Diagnostics[0].Code != "ERA156" {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestStaticFormCallIsResolved(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nCALLFORM VALUE(1)\nCALLFORM MISSING\n@VALUE(ARG)\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{World: "closed"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Errors != 1 || r.Diagnostics[0].Code != "ERA100" || r.Warnings != 0 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestConstantFormCallIsResolved(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM CONST USER_NO = 2\nCALLFORM TARGET_{USER_NO}(1)\n@TARGET_2(ARG)\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Errors != 0 || r.Warnings != 0 || r.Infos != 0 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestBuiltinCommandsRequireOperands(t *testing.T) {
	source := "@MAIN\nVARSET\nSETBIT VALUE\nCLEARBIT\nSWAP VALUE\nSELECTCASE 1\nCASE\nENDSELECT\n"
	result := analyzeSource(t, source, model.Config{})
	if result.Errors != 5 {
		t.Fatalf("operand diagnostics: %+v", result.Diagnostics)
	}
	for _, line := range []int{2, 3, 4, 5, 7} {
		if !hasDiagnostic(result, "ERA156", line) {
			t.Fatalf("missing ERA156 at line %d: %+v", line, result.Diagnostics)
		}
	}
}

func TestDiagnosticLevels(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM USER_VALUE\n#DIMS USER_VALUE\nGOTO DONE\n$DONE\nRETURN\nPRINTL unreachable\nSELECTCASE 1\nCASEELSE\nCASE 1\nENDSELECT\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Errors != 2 || r.Warnings != 1 || r.Infos != 0 {
		t.Fatalf("errors=%d warnings=%d infos=%d diagnostics=%+v", r.Errors, r.Warnings, r.Infos, r.Diagnostics)
	}
}

func TestSIFReturnIsNotUnconditional(t *testing.T) {
	for _, test := range []struct {
		source      string
		line        int
		unreachable bool
	}{
		{"@MAIN\nSIF FLAG:1\nRETURN\nPRINTL reachable\n", 4, false},
		{"@MAIN\nRETURN\nPRINTL unreachable\n", 3, true},
	} {
		result := analyzeSource(t, test.source, model.Config{})
		assertNoUnexpectedErrors(t, result)
		if got := hasDiagnostic(result, "ERA200", test.line); got != test.unreachable {
			t.Fatalf("unreachable=%v, want %v: %+v", got, test.unreachable, result.Diagnostics)
		}
	}
}

func TestSkipBlockIsInformational(t *testing.T) {
	d := t.TempDir()
	s := "[SKIPSTART]\n@BROKEN\nELSE\n[SKIPEND]\n@MAIN\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Errors != 0 || r.Warnings != 0 || r.Infos != 1 || r.Diagnostics[0].Code != "ERA201" {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestEmptySkipBlockIsSilent(t *testing.T) {
	d := t.TempDir()
	s := "[SKIPSTART]\n; retained comment\n\n[SKIPEND]\n@MAIN\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Errors != 0 || r.Warnings != 0 || r.Infos != 0 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestNestedSkipBlockIsRejected(t *testing.T) {
	d := t.TempDir()
	s := "[SKIPSTART]\n[SKIPSTART]\n@INNER\n[SKIPEND]\n@MAIN\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Errors != 0 || r.Warnings != 1 || r.Infos != 1 ||
		r.Diagnostics[0].Code != "ERA201" || r.Diagnostics[1].Code != "ERA039" || r.Diagnostics[1].Line != 2 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestInvalidPreprocessorArgumentsDoNotChangeState(t *testing.T) {
	d := t.TempDir()
	s := "[SKIPSTART extra]\n@AFTER_SKIP\n[IF_DEBUG extra]\n@AFTER_DEBUG\n[IF]\n@MAIN\n[IF DEBUG EXTRA]\n@AFTER_EXTRA\n[ENDIF]\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	lines := map[int]bool{}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA040" {
			lines[diagnostic.Line] = true
		}
		if diagnostic.Code == "ERA029" || diagnostic.Code == "ERA201" {
			t.Fatalf("invalid SKIPSTART changed preprocessor state: %+v", r.Diagnostics)
		}
	}
	if r.Errors != 0 || r.Warnings != 4 || !lines[1] || !lines[3] || !lines[5] || !lines[7] {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestMalformedAndUnknownPreprocessorDirectives(t *testing.T) {
	d := t.TempDir()
	s := "[UNKNOWN]\n[IF_DEBUG] trailing\n[[RENAME_TOKEN]]\n@MAIN\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	lines := map[int]bool{}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA041" {
			lines[diagnostic.Line] = true
		}
	}
	if r.Errors != 0 || r.Warnings != 3 || !lines[1] || !lines[2] || lines[3] {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestValidPreprocessorArguments(t *testing.T) {
	source := "@MAIN\nCALL ONE\nRETURN\n[IF FLAG]\n@ONE\n[ELSEIF OTHER]\n@TWO\n[ELSE]\n@THREE\n[ENDIF]\n[IF_DEBUG]\n@FOUR\n[ENDIF]\n"
	result := analyzeSource(t, source, model.Config{Defines: map[string]bool{"FLAG": true}, World: "closed"})
	assertNoUnexpectedErrors(t, result)
	if result.Functions != 2 || hasAnyDiagnostic(result, "ERA040") || hasAnyDiagnostic(result, "ERA100") {
		t.Fatalf("preprocessor did not select the defined branch: %+v", result)
	}
}

func TestSharpDirectivesStayInERBFunctionHeaders(t *testing.T) {
	d := t.TempDir()
	s := "#DIM GLOBAL\n@MAIN\n[IF_DEBUG]\n[ENDIF]\n#DIM LOCAL\nPRINTL body\n#DIM LATE\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA042" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{1, 7}; !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestSharpDeclarationsRemainValidInERH(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testGlobalsFile), []byte("#DIM SAVEDATA GLOBAL, 10\n"), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA042" {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestSourceTypeRejectsUnsupportedSharpDirectives(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte("@MAIN\n#UNKNOWN\n"), 0644)
	mustWriteFile(t, filepath.Join(d, testGlobalsFile), []byte("#FUNCTION VALUE\n#FUNCTIONS TEXT\n#UNDEF VALUE\n"), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA043" {
			count++
		}
	}
	if r.Errors != 3 || r.Warnings != 1 || count != 1 ||
		!slices.ContainsFunc(r.Diagnostics, func(d Diagnostic) bool { return d.Code == "ERA044" }) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestERHRejectsNonSharpSource(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testGlobalsFile), []byte("VALUE = 1\n@MAIN\n"), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Errors != 2 || !slices.ContainsFunc(r.Diagnostics, func(d Diagnostic) bool { return d.Code == "ERA044" }) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestEmptyObjectMacroIsValid(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testMacrosFile), []byte("#DEFINE UNUSED\n"), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Diagnostics) != 0 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestFunctionKinds(t *testing.T) {
	source := "@MAIN\nCALLF COMMAND\nCALL EXPR\nRETURNF 1\n@COMMAND\n@EXPR\n#FUNCTION\nRETURN 1\n#FUNCTION\n"
	result := analyzeSource(t, source, model.Config{})
	for _, want := range []struct {
		code string
		line int
	}{{"ERA102", 2}, {"ERA102", 3}, {"ERA027", 4}, {"ERA051", 8}, {"ERA042", 9}} {
		if !hasDiagnostic(result, want.code, want.line) {
			t.Fatalf("missing %s on line %d: %+v", want.code, want.line, result.Diagnostics)
		}
	}
	if result.Errors != 4 || result.Warnings != 1 || result.Infos != 0 {
		t.Fatalf("%+v", result.Diagnostics)
	}
}

func TestExpressionFunctionsRejectInputWaitAndFunctionCalls(t *testing.T) {
	d := t.TempDir()
	s := "@VALUE\n#FUNCTION\nCALL HELPER\nPRINTFORMW wait\nINPUT\nCALLF METHOD\nPRINTL safe\nRETURNF 1\n@HELPER\n@METHOD\n#FUNCTION\nRETURNF 1\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA051" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{3, 4, 5}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestAssignmentsAreNotExpressionFunctionCommandsOrCalls(t *testing.T) {
	d := t.TempDir()
	s := `@VALUE
#FUNCTION
CALLNAME:TARGET '= @"%NAME:TARGET%"
RETURNF 1
@Conversation
@MAIN
CSTR:96:0 = Conversation (Tue) 20:00
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Diagnostics) != 0 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestSIFSkipsExcludedSourceAndFormattedConditionQuotes(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
SIF 1
[SKIPSTART]
PRINTL excluded
[SKIPEND]
PRINTFORM @"\@ GET_INT(MASTER, "Religion") ? yes # no \@"
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA034" || diagnostic.Code == "ERA155" || diagnostic.Code == "ERA159" {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestExpressionFunctionsRejectUnsafeTryGotoList(t *testing.T) {
	d := t.TempDir()
	s := "@VALUE\n#FUNCTION\nTRYGOTOLIST\nFUNC LABEL\nENDFUNC\nRETURNF 1\n$LABEL\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA051" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{3, 4}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestDuplicateFunctionsFollowEmueraFirstDefinitionSemantics(t *testing.T) {
	d := t.TempDir()
	s := "@EVENTLOAD\nPRINTL first\n@EVENTLOAD\nPRINTL second\n@NORMAL\n@NORMAL\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range r.Diagnostics {
		if d.Code == "ERA010" {
			t.Fatalf("Emuera permits duplicate function declarations: %+v", r.Diagnostics)
		}
	}
}

func TestDuplicateFunctionBodiesOwnTheirLocalLabels(t *testing.T) {
	d := t.TempDir()
	s := "@SAME\nGOTO FIRST\n$FIRST\n@SAME\nGOTO SECOND\n$SECOND\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA101" || diagnostic.Code == "ERA206" {
			t.Fatalf("jump checked against another duplicate body: %+v", diagnostic)
		}
	}
}

func TestEventHandlerBodiesOwnTheirLocalLabels(t *testing.T) {
	d := t.TempDir()
	s := "@EVENTLOAD\nGOTO SAME\n$SAME\n@EVENTLOAD\nGOTO SAME\n$SAME\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA012" || diagnostic.Code == "ERA101" {
			t.Fatalf("event handler labels leaked across bodies: %+v", diagnostic)
		}
	}
}

func TestDuplicateFunctionBodiesDoNotEmitCrossReferenceErrors(t *testing.T) {
	d := t.TempDir()
	s := "@SAME\nPRINTL selected\n@SAME\nCALL MISSING\nPRINTV MISSING_EXPR()\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA100" || diagnostic.Code == "ERA177" {
			t.Fatalf("duplicate provider selection is not proven: %+v", diagnostic)
		}
	}
}

func TestEncodingDiagnostics(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, "legacy.erb"), []byte("@MAIN\nPRINTL \x93\xfa\x96\x7b\x8c\xea\n"), 0644)
	mustWriteFile(t, filepath.Join(d, "utf16.erb"), []byte{0xff, 0xfe, '@', 0, 'U', 0, 'T', 0, 'F', 0, '1', 0, '6', 0}, 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string]int{}
	for _, diagnostic := range r.Diagnostics {
		codes[diagnostic.Code]++
	}
	if r.Errors != 0 || r.Warnings != 0 || r.Infos != 2 || codes["ERA002"] != 1 || codes["ERA003"] != 1 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestRejectsMalformedUTF16(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, "bad.erb"), []byte{0xff, 0xfe, 0x00}, 0644)
	result, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if result.Errors != 1 || !hasDiagnostic(result, "ERA001", 1) {
		t.Fatalf("%+v", result.Diagnostics)
	}
}

func TestExtendedControlAndStaticChecks(t *testing.T) {
	source := "@MAIN\n#DIM CONST USER_LIMIT = 1\nBREAK\nSIF 1\n$NEXT\nDATALIST\nENDLIST\nTRYCCALL MAYBE\nCATCH\nENDCATCH\nSELECTCASE 1\nCASE 1\nPRINTL first\nCASE 1\nENDSELECT\nUSER_LIMIT = 2\nTRYCALL OPTIONAL\n@VALUE\n#FUNCTION\nRETURNF 1\n"
	result := analyzeSource(t, source, model.Config{World: "closed"})
	for _, want := range []struct {
		code string
		line int
	}{{"ERA035", 3}, {"ERA034", 4}, {"ERA171", 6}, {"ERA022", 7}, {"ERA202", 8}, {"ERA133", 14}, {"ERA134", 16}, {"ERA202", 17}} {
		if !hasDiagnostic(result, want.code, want.line) {
			t.Fatalf("missing %s on line %d: %+v", want.code, want.line, result.Diagnostics)
		}
	}
	if result.Errors != 4 || result.Warnings != 2 || result.Infos != 2 {
		t.Fatalf("%+v", result.Diagnostics)
	}
}

func TestPrintDataStructureValidation(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nDATA orphan\nPRINTDATA\nPRINTL invalid\n$LABEL\nSTRDATA TEXT\nENDDATA\nPRINTDATA\nENDDATA\nPRINTDATA\nDATALIST\nENDLIST\nENDDATA\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string]int{}
	for _, diagnostic := range r.Diagnostics {
		codes[diagnostic.Code]++
	}
	if codes["ERA171"] != 4 || codes["ERA207"] != 3 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestSIFSkipsCommentLines(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM CONST ZERO = 0\nSIF ZERO\n; the guarded statement is below\n\nPRINTL dead\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string]int{}
	for _, diagnostic := range r.Diagnostics {
		codes[diagnostic.Code]++
	}
	if codes["ERA034"] != 0 || codes["ERA153"] != 0 || codes["ERA208"] != 1 || codes["ERA218"] != 1 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestMultilineSIFUsesContinuationEndAsPhysicalLine(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n{\nSIF FLAG:0\n || FLAG:1\n}\nPRINTL guarded\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA208" {
			t.Fatalf("the guarded statement immediately follows the continuation block: %+v", r.Diagnostics)
		}
	}
}

func TestLocalSizesAndGotoReachability(t *testing.T) {
	source := "@MAIN\n#LOCALSIZE 2\n#DIM TABLE, 2, 3\nLOCAL:2 = 1\nTABLE:1:3 = 1\nRETURN\n@GOTO_TEST\nGOTO LIVE\nPRINTL dead\n$LIVE\nPRINTL live\nGOTO END\n$OTHER\nPRINTL still-dead\n$END\nRETURN\n"
	result := analyzeSource(t, source, model.Config{})
	assertNoUnexpectedErrors(t, result)
	for _, want := range []struct {
		code string
		line int
	}{{"ERA138", 4}, {"ERA138", 5}, {"ERA200", 9}, {"ERA200", 14}} {
		if !hasDiagnostic(result, want.code, want.line) {
			t.Fatalf("missing %s on line %d: %+v", want.code, want.line, result.Diagnostics)
		}
	}
	if result.Warnings != 4 {
		t.Fatalf("%+v", result.Diagnostics)
	}
}

func TestDynamicFormVariants(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nCALLFORM MATCH_{FLAG:0}\nTRYCCALLFORM ABSENT_{FLAG:0}\nCATCH\nENDCATCH\n@MATCH_OK\nRETURN\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{World: "closed"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Infos != 1 || r.Diagnostics[0].Code != "ERA204" {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestDynamicFormPrefixAcceptsConfiguredBuiltin(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nTRYCALLFORM PROJECT_{ARG}\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{World: "closed", Builtins: map[string]bool{"PROJECT_HOOK": true}})
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA204" {
			t.Fatalf("configured builtins participate in Form-prefix resolution: %+v", r.Diagnostics)
		}
	}
}

func TestExtendedLiteralTypeMacroAndCSVChecks(t *testing.T) {
	d := t.TempDir()
	mustMkdir(t, filepath.Join(d, "CSV"), 0755)
	mustWriteFile(t, filepath.Join(d, "emuera.config"), []byte("Search subfolders:NO\nUse _Rename.csv file:YES\nIgnore case:NO\n"), 0644)
	mustWriteFile(t, filepath.Join(d, "CSV", testVariableSizeFile), []byte("FLAG,100\nFLAG,101\nBAD,0\n"), 0644)
	mustWriteFile(t, filepath.Join(d, "CSV", "_Rename.csv"), []byte("FLAG:101,too far\n"), 0644)
	mustWriteFile(t, filepath.Join(d, "CSV", "_Replace.csv"), []byte{0xff, 0xfe, 0x00}, 0644)
	mustWriteFile(t, filepath.Join(d, testMacrosFile), []byte("#DEFINE MACRO_A MACRO_B\n#DEFINE MACRO_A MACRO_B\n#DEFINE MACRO_B MACRO_A\n"), 0644)
	s := "@MAIN\n#DIMS TEXT\n#DIM NUMBER\nCALL MACRO_A\n[ELSE]\nTEXT = 1\nNUMBER = \"x\"\nLOCAL:0 = 1 / 0\nFOR LOCAL,0,3,0\nNEXT\nCALLF VALUE,1,2\n@VALUE(ARG)\n#FUNCTION\nRETURNF \"x\"\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, d := range r.Diagnostics {
		seen[d.Code] = true
	}
	for _, code := range []string{"ERA139", "ERA140", "ERA141", "ERA142", "ERA143", "ERA144", "ERA145", "ERA146", "ERA147", "ERA148", "ERA149", "ERA150"} {
		if !seen[code] {
			t.Fatalf("missing %s: %+v", code, r.Diagnostics)
		}
	}
}

func TestVariableSizeNegativeValueForbidsVariable(t *testing.T) {
	d := t.TempDir()
	mustMkdir(t, filepath.Join(d, "CSV"), 0755)
	mustWriteFile(t, filepath.Join(d, "CSV", testVariableSizeFile), []byte("A,-1\nB,-1,-1\nC,0\n"), 0644)
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(testMainHeader), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var invalid []Diagnostic
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA140" {
			invalid = append(invalid, diagnostic)
		}
	}
	if len(invalid) != 1 || invalid[0].Line != 3 {
		t.Fatalf("VariableSize diagnostics = %+v", invalid)
	}
}

func TestNestedCallsDimensionsAndConditionalElseIf(t *testing.T) {
	d := t.TempDir()
	mustMkdir(t, filepath.Join(d, "CSV"), 0755)
	mustWriteFile(t, filepath.Join(d, "CSV", testVariableSizeFile), []byte("DE,2,3\n"), 0644)
	s := "[IF_A]\nCALL MISSING\n[ELSEIF_B]\nCALL OK\n[ENDIF]\n@MAIN\nCALL INPUTINT(0, 1, 2)\nCALL F(1, 2)\nDE:1:3 = 0\nIF 0\nPRINTL dead\nENDIF\n@F(ARG)\n@OK\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{World: "open", Defines: map[string]bool{"B": true}})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, d := range r.Diagnostics {
		seen[d.Code]++
	}
	if seen["ERA100"] != 0 || seen["ERA137"] != 1 || seen["ERA139"] != 1 || seen["ERA217"] != 1 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestInvalidLocalDeclaration(t *testing.T) {
	result := analyzeSource(t, "@MAIN\n#LOCALSIZE 0\n#DIM DYNAMIC STATIC TABLE,0\n", model.Config{})
	if result.Errors != 1 || result.Warnings != 1 || !hasDiagnostic(result, "ERA151", 2) || hasDiagnostic(result, "ERA151", 3) || !hasDiagnostic(result, "ERA170", 3) {
		t.Fatalf("%+v", result.Diagnostics)
	}
}

func TestDeclarationsRequireNamesAndSizes(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#LOCALSIZE\n#LOCALSSIZE\n#DIM\n#DIMS CONST\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string]int{}
	for _, diagnostic := range r.Diagnostics {
		codes[diagnostic.Code]++
	}
	if r.Errors != 4 || codes["ERA057"] != 2 || codes["ERA170"] != 2 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestDimModifiersMustPrecedeVariableName(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM VALUE CONST = 1\n#DIM VALUE EXTRA\n#DIM CONST VALID = 1\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var count int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA170" {
			count++
		}
	}
	if r.Errors != 2 || count != 2 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestDuplicateLocalDeclarationIsError(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM VALUE\n#DIMS VALUE\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Errors != 1 || r.Diagnostics[0].Code != "ERA130" {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestDuplicateLocalSizeWarnsAndUsesLatestValue(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#LOCALSIZE 1\n#LOCALSIZE 2\nLOCAL:1 = 0\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Errors != 0 || r.Warnings != 1 || r.Diagnostics[0].Code != "ERA185" {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestDimModifierAndInitializerValidation(t *testing.T) {
	d := t.TempDir()
	globals := "#DIM DYNAMIC OUTSIDE\n#DIM CONST MISSING\n#DIM REF BADREF,1\n#DIM REF INIT = 0\n#DIM CHARADATA SAVEDATA CHARA = 0\n#DIM REF VALID\n"
	locals := "@MAIN\n#DIM GLOBAL USER_LOCAL\n#DIM CONST DYNAMIC BOTH = 0\n#DIM TABLE,2,2 = 1\n#DIM CONST OK = 1\n#DIM DYNAMIC TEMP\n"
	mustWriteFile(t, filepath.Join(d, testGlobalsFile), []byte(globals), 0644)
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(locals), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	count, disabled := 0, 0
	for _, diagnostic := range r.Diagnostics {
		switch diagnostic.Code {
		case "ERA170":
			count++
		case "ERA213":
			disabled++
		}
	}
	if r.Errors != 9 || count != 8 || disabled != 1 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestDimRankSizeAndInitializerLimits(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testGlobalsFile), []byte("#DIM CHARADATA CHARA,1,1,1\n"), 0644)
	source := "@MAIN\n#DIM HUGE,1001,1000\n#DIM RANK,1,1,1,1\n#DIM CONST SHORT,2 = 1\n#DIM VALUES,1 = 1,2\n#DIM EMPTY =\n#DIM CONST TRAILING,2 = 1,2,\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(source), 0644)
	result, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if result.Errors != 6 {
		t.Fatalf("%+v", result.Diagnostics)
	}
	for _, line := range []int{1, 2, 3, 4, 5, 6} {
		if !hasDiagnostic(result, "ERA170", line) {
			t.Fatalf("missing ERA170 at line %d: %+v", line, result.Diagnostics)
		}
	}
}

func TestDimInitializerTypeAndOmission(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM NUMERIC = \"wrong\"\n#DIMS STRING = 1\n#DIM OMITTED,3 = 1,,3\n#DIM UNKNOWN = PROJECT_VALUE\n#DIMS VALID = \"x\", \"y\",\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{World: "open"})
	if err != nil {
		t.Fatal(err)
	}
	var count int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA170" {
			count++
		}
	}
	if r.Errors != 3 || count != 3 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestStructuralCommandArgumentContracts(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nASSERT \"wrong\"\nDO\nLOOP\nIF 1\nELSE extra\nENDIF extra\nTRYGOTOLIST extra\nENDFUNC extra\nWAIT 1\nRESETCOLOR red\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string]int{}
	for _, diagnostic := range r.Diagnostics {
		codes[diagnostic.Code]++
	}
	if r.Errors != 0 || r.Warnings != 7 || codes["ERA156"] != 0 || codes["ERA184"] != 1 || codes["ERA192"] != 6 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestDebugOnlyArgumentsRemainUnparsed(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
ASSERT 1 / 0
ASSERT "unterminated
DEBUGPRINTFORM {MISSING(1 / 0)}
DEBUGCLEAR ignored
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{World: "closed"})
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		switch diagnostic.Code {
		case "ERA146", "ERA155", "ERA177", "ERA192":
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestDebugModeAnalyzesDebugOnlyArguments(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
ASSERT 1 / 0
ASSERT "unterminated
DEBUGPRINTFORM {MISSING(1 / 0)}
DEBUGCLEAR ignored
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{World: "closed", Debug: true})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, diagnostic := range r.Diagnostics {
		seen[diagnostic.Code] = true
	}
	for _, code := range []string{"ERA146", "ERA155", "ERA177", "ERA192"} {
		if !seen[code] {
			t.Fatalf("missing %s: %+v", code, r.Diagnostics)
		}
	}
}

func TestNumericCommandArgumentContracts(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nCLEARLINE\nDELDATA \"wrong\"\nFONTSTYLE\nRANDOMIZE \"wrong\"\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string]int{}
	for _, diagnostic := range r.Diagnostics {
		codes[diagnostic.Code]++
	}
	if r.Errors != 2 || r.Warnings != 1 || codes["ERA156"] != 2 || codes["ERA184"] != 1 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestReturnVarsizeAndStrdataArgumentContracts(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM VALUES,2\n#DIM NUMBER\n#DIMS TEXT\n#DIMS CONST FIXED = \"x\"\nVARSIZE\nVARSIZE 1\nVARSIZE VALUES,ignored\nSTRDATA \"wrong\"\nENDDATA\nSTRDATA NUMBER\nENDDATA\nSTRDATA FIXED\nENDDATA\nSTRDATA TEXT\nENDDATA\nSTRDATA\nENDDATA\n@RETURN_ONE\nRETURN 1,,2\n@RETURN_TWO\nRETURN \"wrong\"\n@RETURN_THREE\nRETURN 1,\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string][]int{}
	for _, diagnostic := range r.Diagnostics {
		codes[diagnostic.Code] = append(codes[diagnostic.Code], diagnostic.Line)
	}
	if want := []int{6, 7, 9, 11, 13, 20, 22}; r.Errors != len(want) || !slices.Equal(codes["ERA156"], want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
	if !slices.Equal(codes["ERA189"], []int{8}) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestOutputTargetAndArrayCopyContracts(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM NUMBERS,2\n#DIM MATRIX,2,2\n#DIMS TEXTS,2\n#DIM CONST FIXED,2 = 1,2\nPRINTCPERLINE 1\nPRINTCPERLINE TEXTS\nSAVENOS FIXED\nSAVENOS\nARRAYCOPY \"NUMBERS\"\nARRAYCOPY 1,\"NUMBERS\"\nARRAYCOPY \"NUMBERS\",\"FIXED\"\nARRAYCOPY \"NUMBERS\",\"TEXTS\"\nARRAYCOPY \"NUMBERS\",\"MATRIX\"\nARRAYCOPY \"NUMBERS\",\"UNKNOWN\"\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA156" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{6, 7, 8, 10, 11, 12, 13, 14, 15}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestImplicitDimensionIsOneDimensional(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM DEFAULT\n#DIM EXPLICIT,2\nARRAYSHIFT DEFAULT,1,0\nARRAYCOPY \"DEFAULT\",\"EXPLICIT\"\nCALL REF1,DEFAULT\n@REF1(TABLE)\n#DIM REF TABLE,0\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Errors != 0 {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestArraySortAndRemoveRankContracts(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM DEFAULT\n#DIM VALUES,3\n#DIM MATRIX,2,2\n#DIM CONST FIXED,2 = 1,2\nARRAYREMOVE DEFAULT,0,1\nARRAYREMOVE MATRIX,0,1\nARRAYSORT\nARRAYSORT 1\nARRAYSORT MATRIX\nARRAYSORT FIXED\nARRAYSORT VALUES,WRONG\nARRAYSORT VALUES,FORWARD,\"bad\"\nARRAYSORT VALUES,BACK,0,\nARRAYSORT VALUES,FORWARD,0,1,2\nARRAYSORT VALUES,1\nARRAYSORT DEFAULT\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var errors, warnings []int
	for _, diagnostic := range r.Diagnostics {
		switch diagnostic.Code {
		case "ERA156":
			errors = append(errors, diagnostic.Line)
		case "ERA190":
			warnings = append(warnings, diagnostic.Line)
		}
	}
	if want := []int{7, 8, 9, 10, 11, 12, 13, 14}; r.Errors != len(want) || !slices.Equal(errors, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
	if r.Warnings != 1 || !slices.Equal(warnings, []int{15}) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestStringAndHTMLCommandContracts(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM NUMBER\n#DIM CONST FIXED = 1\n#DIMS TEXT\n#DIMS MATRIX,2,2\nLOADCHARA\nLOADVAR 1\nHTML_PRINT\nHTML_PRINT 1\nHTML_PRINT \"ok\",\"bad\"\nHTML_PRINT_ISLAND \"ok\",0,1\nHTML_TAGSPLIT\nHTML_TAGSPLIT 1\nHTML_TAGSPLIT \"ok\",NUMBER\nHTML_TAGSPLIT \"ok\",MATRIX\nHTML_TAGSPLIT \"ok\",TEXT,FIXED\nHTML_TAGSPLIT \"ok\",TEXT,TEXT\nHTML_TAGSPLIT \"ok\",TEXT,NUMBER\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA156" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestSortCharaAndCustomDrawLineContracts(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM USER_LOCAL\nCUSTOMDRAWLINE\nCUSTOMDRAWLINE ---\nSORTCHARA\nSORTCHARA FORWARD\nSORTCHARA BACK,ignored\nSORTCHARA 1\nSORTCHARA USER_LOCAL\nSORTCHARA CFLAG,WRONG\nSORTCHARA CFLAG,FORWARD,ignored\nSORTCHARA CFLAG,BACK\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string][]int{}
	for _, diagnostic := range r.Diagnostics {
		codes[diagnostic.Code] = append(codes[diagnostic.Code], diagnostic.Line)
	}
	if want := []int{3, 8, 9, 10}; r.Errors != len(want) || !slices.Equal(codes["ERA156"], want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
	if want := []int{7, 11}; r.Warnings != len(want) || !slices.Equal(codes["ERA191"], want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestSingleExpressionCommandContracts(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nIF 1,2\nENDIF\nFONTSTYLE 1,2\nINPUTMOUSEKEY \"bad\"\nAWAIT \"bad\"\nSETFONT 1\nSETFONT \"ok\",\"extra\"\nBREAKBUTTON 1,2\nFONTSTYLE\nINPUTMOUSEKEY\nAWAIT\nSETFONT\nBREAKBUTTON \"ignored\"\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string][]int{}
	for _, diagnostic := range r.Diagnostics {
		codes[diagnostic.Code] = append(codes[diagnostic.Code], diagnostic.Line)
	}
	if want := []int{5, 6, 7}; r.Errors != len(want) || !slices.Equal(codes["ERA156"], want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
	if want := []int{2, 4, 8, 9}; r.Warnings != len(want) || !slices.Equal(codes["ERA192"], want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestFixedArityExcessArgumentsAreWarnings(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM USER_NUMBER\n#DIMS USER_TEXT\nBAR 1,2,3,4\nPOWER USER_NUMBER,1,2,3\nPRINTBUTTON \"x\",1,2\nSETCOLOR 1,2,3,4\nSPLIT \"x\",\":\",USER_TEXT,USER_NUMBER,1\nSAVEDATA 1,\"x\",0\nTINPUT 1,2,3,\"x\",4,5,6\nSWAPCHARA 1,2,3\nARRAYREMOVE USER_NUMBER,0,1,2\nARRAYSHIFT USER_NUMBER,1,0,0,1,2\nSWAP USER_NUMBER,USER_NUMBER,USER_NUMBER\nARRAYCOPY \"USER_NUMBER\",\"USER_NUMBER\",\"USER_NUMBER\"\nHTML_TAGSPLIT \"x\",USER_TEXT,USER_NUMBER,0\nPRINTCPERLINE USER_NUMBER,USER_NUMBER\nSTRDATA USER_TEXT,USER_TEXT\nDATA value\nENDDATA\nPRINTDATA USER_NUMBER,USER_NUMBER\nDATA value\nENDDATA\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA192" {
			lines = append(lines, diagnostic.Line)
		}
	}
	want := []int{4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 21}
	if r.Errors != 0 || r.Warnings != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestLiteralCommandRanges(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nAWAIT -1\nAWAIT 10001\nAWAIT 10000\nTOOLTIP_SETDELAY -1\nTOOLTIP_SETDURATION 2147483648\nTOOLTIP_SETCOLOR\nTOOLTIP_SETCOLOR 0,16777215\nTOOLTIP_SETCOLOR -1,0\nTOOLTIP_SETCOLOR 0,16777216\nTOOLTIP_SETCOLOR 0,0,0\nCLEARLINE 0\nFONTSTYLE -1\nFONTSTYLE 16\nFONTSTYLE 15\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string][]int{}
	for _, diagnostic := range r.Diagnostics {
		codes[diagnostic.Code] = append(codes[diagnostic.Code], diagnostic.Line)
	}
	if want := []int{2, 3, 5, 6, 7, 9, 10}; r.Errors != len(want) || !slices.Equal(codes["ERA156"], want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
	if r.Warnings != 4 || !slices.Equal(codes["ERA192"], []int{11}) || !slices.Equal(codes["ERA193"], []int{12, 13, 14}) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestResetStainRejectsImpossibleCharacterSlots(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
RESET_STAIN -1
RESET_STAIN 2147483647
RESET_STAIN 2147483646
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA156" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{2, 3}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestBuiltinPseudoVariableDomains(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
IF ISTIMEOUT < 0
PRINTL dead timeout
ENDIF
IF CHARANUM < 0
PRINTL dead count
ENDIF
IF __INT_MAX__ != 9223372036854775807
PRINTL dead max
ENDIF
IF __INT_MIN__ != (-9223372036854775807 - 1)
PRINTL dead min
ENDIF
@SHADOW
#DIM USER_TIMEOUT
#DIM USER_COUNT
USER_TIMEOUT = -1
USER_COUNT = -1
IF USER_TIMEOUT < 0
PRINTL live timeout
ENDIF
IF USER_COUNT < 0
PRINTL live count
ENDIF
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{})
	if err != nil {
		t.Fatal(err)
	}
	var dead []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA200" {
			dead = append(dead, diagnostic.Line)
		}
	}
	if want := []int{9, 12, 19, 22}; r.Errors != 0 || !slices.Equal(dead, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestAbstractFlowForgetsAmbiguousCharacterDeletion(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nDELALLCHARA\nADDVOIDCHARA\nDELCHARA FLAG:0\nIF CHARANUM == 0\nENDIF\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA200" && diagnostic.Line == 5 {
			t.Fatalf("%+v", r.Diagnostics)
		}
	}
}

func TestCurrentFunctionBuiltinContext(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
IF GETDOINGFUNCTION() != "MAIN"
PRINTL dead method
ENDIF
IF __FUNCTION__ != "MAIN"
PRINTL dead variable
ENDIF
CALL HELPER
IF GETDOINGFUNCTION() != "MAIN"
PRINTL dead after call
ENDIF
@HELPER
#DIMS USER_FUNCTION
USER_FUNCTION '= "shadow"
IF USER_FUNCTION != "HELPER"
PRINTL live shadow
ENDIF
IF GETDOINGFUNCTION() != "HELPER"
PRINTL dead helper
ENDIF
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{})
	if err != nil {
		t.Fatal(err)
	}
	var dead []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA200" {
			dead = append(dead, diagnostic.Line)
		}
	}
	if want := []int{15}; r.Errors != 0 || !slices.Equal(dead, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestPureBuiltinConstantsFeedDiagnostics(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nAWAIT MAX(-2,-1)\nSIF ABS(0)\nPRINTL dead\nAWAIT MAX(1,2)\nSIF INRANGE(4,4,6)\nPRINTL live\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string][]int{}
	for _, diagnostic := range r.Diagnostics {
		codes[diagnostic.Code] = append(codes[diagnostic.Code], diagnostic.Line)
	}
	if r.Errors != 1 || r.Warnings != 1 ||
		!slices.Equal(codes["ERA156"], []int{2}) || !slices.Equal(codes["ERA153"], []int{4}) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestKnownSymbolQueriesFeedCFG(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testMacrosFile), []byte("#DEFINE FEATURE 1\n"), 0644)
	s := `@MAIN
CALL TOUCH
IF ISDEFINED("FEATURE") == 0
PRINTL dead macro branch
ENDIF
IF EXISTFUNCTION("NUMERIC") != 2
PRINTL dead numeric branch
ENDIF
IF EXISTFUNCTION("string", 1) != 3
PRINTL dead string branch
ENDIF
IF EXISTMETH("NUMERIC") != 1
PRINTL dead method branch
ENDIF
IF ISDEFINED("MISSING")
PRINTL maybe missing macro
ENDIF
IF EXISTFUNCTION("numeric") == 0
PRINTL maybe case-sensitive lookup
ENDIF
@TOUCH
@NUMERIC
#FUNCTION
RETURNF 0
@STRING
#FUNCTIONS
RETURNF ""
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA200" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{4, 7, 10, 13}; r.Warnings != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestCBGClearDoesNotPublishIncorrectResult(t *testing.T) {
	result := analyzeSource(t, "@MAIN\nCBGCLEAR\nIF RESULT != 1\nPRINTL dead\nENDIF\n", model.Config{})
	assertNoUnexpectedErrors(t, result)
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" && diagnostic.Line == 3 && strings.Contains(diagnostic.Message, "provably true") {
			t.Fatalf("incorrect CBG result: %+v", result.Diagnostics)
		}
	}
}

func TestAbstractFlowTracksExactDataTableReleaseResult(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
DT_RELEASE "missing"
IF RESULT != 1
PRINTL dead
ENDIF
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string][]int{}
	for _, diagnostic := range r.Diagnostics {
		codes[diagnostic.Code] = append(codes[diagnostic.Code], diagnostic.Line)
	}
	if r.Warnings != 1 || !slices.Equal(codes["ERA200"], []int{3}) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestAbstractFlowTracksLiteralResourceLifecycle(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
MAP_RELEASE "m"
IF MAP_EXIST("m")
ENDIF
N = MAP_CREATE("m")
IF N != 1
ENDIF
N = MAP_CREATE("m")
IF N
ENDIF
XML_RELEASE 0
IF XML_EXIST(0)
ENDIF
GDISPOSE 7
IF GCREATED(7)
ENDIF
SPRITEDISPOSE "Asset"
IF SPRITECREATED("asset")
ENDIF
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA200" && strings.HasPrefix(diagnostic.Message, "condition is provably") {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{3, 6, 9, 12, 15, 18}; !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestAbstractFlowForgetsDynamicResourceID(t *testing.T) {
	dynamic := analyzeSource(t, "@MAIN\nMAP_RELEASE NAME\nIF MAP_EXIST(NAME)\nENDIF\n", model.Config{Engine: testEngineEM})
	assertNoUnexpectedErrors(t, dynamic)
	if hasDiagnostic(dynamic, "ERA200", 3) {
		t.Fatalf("dynamic resource key was certified: %+v", dynamic.Diagnostics)
	}
	literal := analyzeSource(t, "@MAIN\nMAP_RELEASE \"fixed\"\nIF MAP_EXIST(\"fixed\")\nENDIF\n", model.Config{Engine: testEngineEM})
	assertNoUnexpectedErrors(t, literal)
	if !hasDiagnostic(literal, "ERA200", 3) {
		t.Fatalf("literal absent-resource control was not certified: %+v", literal.Diagnostics)
	}
}

func TestAbstractFlowRejectsImpossibleCurrentAlignment(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
IF CURRENTALIGN() == "MIDDLE"
PRINTL dead
ENDIF
IF CURRENTALIGN() == "LEFT"
PRINTL maybe
ENDIF
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{})
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string][]int{}
	for _, diagnostic := range r.Diagnostics {
		codes[diagnostic.Code] = append(codes[diagnostic.Code], diagnostic.Line)
	}
	if r.Warnings != 1 || !slices.Equal(codes["ERA200"], []int{3}) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestSingleArraySortDoesNotPublishUnsupportedPostState(t *testing.T) {
	source := "@MAIN\n#DIM USER_KEYS, 2\n#DIM USER_VALUE\nUSER_VALUE = 1\nARRAYMSORT USER_KEYS\nIF RESULT != 1\nPRINTL dead\nENDIF\nIF USER_VALUE != 1\nPRINTL dead\nENDIF\n"
	result := analyzeSource(t, source, model.Config{})
	assertNoUnexpectedErrors(t, result)
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" && strings.Contains(diagnostic.Message, "provably true") {
			t.Fatalf("incorrect sort post-state: %+v", result.Diagnostics)
		}
	}
}

func TestExactStringConditionsFeedCFG(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
IF "a" != "a"
PRINTL dead literal
ENDIF
SIF TOSTR(2) == "2"
PRINTL live
IF RESULTS == "x"
PRINTL maybe
ENDIF
IF TOINT("2.9") != 2
PRINTL dead conversion
ENDIF
IF GETDISPLAYLINE(-1) != ""
PRINTL dead display line
ENDIF
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := AnalyzeWithOptions(d, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	var warningLines, infoLines []int
	for _, diagnostic := range r.Diagnostics {
		switch diagnostic.Code {
		case "ERA200":
			warningLines = append(warningLines, diagnostic.Line)
		case "ERA217":
			infoLines = append(infoLines, diagnostic.Line)
		}
	}
	if want := []int{11}; r.Errors != 0 || r.Warnings != len(want) || r.Infos != 1 ||
		!slices.Equal(warningLines, want) || !slices.Equal(infoLines, []int{3}) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestPrintShapeContracts(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nPRINT_RECT\nPRINT_RECT 1\nPRINT_RECT 1,2\nPRINT_RECT 1,2,3\nPRINT_RECT 1,2,3,4\nPRINT_RECT \"bad\"\nPRINT_RECT 1px\nPRINT_SPACE\nPRINT_SPACE 1\nPRINT_SPACE 1,2\nPRINT_SPACE 1,2,3,4\nPRINT_SPACE 1px\nPRINT_SPACE \"bad\"\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string][]int{}
	for _, diagnostic := range r.Diagnostics {
		codes[diagnostic.Code] = append(codes[diagnostic.Code], diagnostic.Line)
	}
	if want := []int{2, 4, 5, 7, 9, 11, 14}; r.Errors != len(want) || !slices.Equal(codes["ERA156"], want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
	if r.Warnings != 1 || !slices.Equal(codes["ERA194"], []int{12}) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestPrintImageContracts(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nPRINT_IMG\nPRINT_IMG 1\nPRINT_IMG \"main\"\nPRINT_IMG \"main\",\"button\",\"map\",1px,2,3\nPRINT_IMG \"main\",1,\"late\"\nPRINT_IMG \"main\",\"button\",\"map\",\"late\"\nPRINT_IMG \"main\",1,2,3,4\nPRINT_IMG \"main\",1px\nPRINT_IMG \"main\",,1\nPRINT_IMG \"main\",\"button\",\"map\",1,2,3,4\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA156" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{2, 3, 6, 7, 8, 10, 11}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestSoundCommandContracts(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nPLAYBGM\nPLAYBGM 1\nPLAYBGM \"bgm.ogg\",\"ignored\"\nPLAYSOUND\nPLAYSOUND 1\nPLAYSOUND \"sound.wav\",\"bad\"\nPLAYSOUND \"sound.wav\",1,2\nPLAYBGM \"bgm.ogg\"\nPLAYSOUND \"sound.wav\",2\nTOOLTIP_SETFONT\nTOOLTIP_SETFONT 1\nTOOLTIP_SETFONT \"font\",1\nTOOLTIP_SETFONT \"font\"\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string][]int{}
	for _, diagnostic := range r.Diagnostics {
		codes[diagnostic.Code] = append(codes[diagnostic.Code], diagnostic.Line)
	}
	if want := []int{2, 3, 5, 6, 7, 8, 11, 12}; r.Errors != len(want) || !slices.Equal(codes["ERA156"], want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
	if r.Warnings != 2 || !slices.Equal(codes["ERA192"], []int{4, 13}) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestRawCommandContracts(t *testing.T) {
	d := t.TempDir()
	s := "@A\nBEGIN\n@B\nFORCE_BEGIN\n@C\nSETCOLORBYNAME\n@D\nSETBGCOLORBYNAME transparent\n@E\nALIGNMENT\n@F\nALIGNMENT JUSTIFY\n@G\nBEGIN TRAIN\n@H\nALIGNMENT CENTER\n@I\nSETCOLORBYNAME red\n@J\nCALLEVENT\n@K\nSETBGIMAGE\n@L\nREMOVEBGIMAGE\n@M\nSETCOLORBYNAME notacolor\n@N\nSETBGCOLORBYNAME buttonface\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA156" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{2, 4, 6, 8, 10, 12, 20, 22, 24, 26}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestBackgroundRawCommandContracts(t *testing.T) {
	d := t.TempDir()
	s := `@MAIN
SETBGIMAGE bg, bad
SETBGIMAGE bg, 0, 9223372036854775808
SETBGIMAGE bg, 0x10, 255
SETBGIMAGE bg, 0, 255, ignored
REMOVEBGIMAGE bg, ignored
SETBGIMAGE bg, -1, +255
SETBGIMAGE bg, {DEPTH}, %OPACITY%
SETBGIMAGE bg
REMOVEBGIMAGE bg
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string][]int{}
	for _, diagnostic := range r.Diagnostics {
		codes[diagnostic.Code] = append(codes[diagnostic.Code], diagnostic.Line)
	}
	if want := []int{2, 3, 4}; r.Errors != len(want) || !slices.Equal(codes["ERA156"], want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
	if want := []int{5, 6}; r.Warnings != len(want) || !slices.Equal(codes["ERA192"], want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestCVarSetContracts(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM USER_LOCAL\nCVARSET\nCVARSET 1\nCVARSET USER_LOCAL\nCVARSET CFLAG,0,0,0,1,2\nCVARSET CFLAG,0,0,\"bad\"\nCVARSET CFLAG,,0\nCVARSET CFLAG,0,0,0,1\nCVARSET CFLAG,0,0,-1\nCVARSET CFLAG,0,0,0,-1\nCVARSET CFLAG,0,0,-4294967296\nCVARSET CFLAG,0,0,2147483647\nCVARSET CFLAG,0,0,2147483646\nCVARSET CFLAG,0,0,0,2147483647\nCVARSET CFLAG,0,0,6442450943\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string][]int{}
	for _, diagnostic := range r.Diagnostics {
		codes[diagnostic.Code] = append(codes[diagnostic.Code], diagnostic.Line)
	}
	// The end on line 11 is reached only when character zero exists.
	if want := []int{3, 4, 5, 7, 8, 10, 13, 16}; r.Errors != len(want) || !slices.Equal(codes["ERA156"], want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
	if r.Warnings != 1 || !slices.Equal(codes["ERA192"], []int{6}) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestPrintDataArgumentContractsUseSourceCommand(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM NUMBER\n#DIMS TEXT\n#DIM CONST FIXED = 1\nPRINTDATA \"wrong\"\nDATA value\nENDDATA\nPRINTDATAL TEXT\nDATA value\nENDDATA\nPRINTDATAK FIXED\nDATA value\nENDDATA\nPRINTDATAD NUMBER\nDATA value\nENDDATA\nPRINTDATA\nDATA value\nENDDATA\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA156" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{5, 8, 11}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestBarAndPowerArgumentContracts(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIMS TEXT\n#DIM CONST FIXED = 1\nBAR 1,2\nBARL 1,\"wrong\",3\nBAR 1,0,1\nBARL 1,1,0\nBAR 1,1,100\nPOWER 1,2,3\nPOWER TEXT,2,3\nPOWER FIXED,2,3\nPOWER RESULT,\"wrong\",3\nPOWER RESULT,0,-1\nPOWER RESULT,2,10\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA156" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{4, 5, 6, 7, 8, 9, 10, 11, 12, 13}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestTimesArgumentContract(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM VALUE\n#DIMS TEXT\n#DIM CONST FIXED = 1\nTIMES VALUE\nTIMES 1,2.5\nTIMES TEXT,2.5\nTIMES FIXED,2.5\nTIMES VALUE,1 + 2\nTIMES VALUE,2.5,ignored\nTIMES VALUE,NaN\nTIMES VALUE,-1.25e2\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string][]int{}
	for _, diagnostic := range r.Diagnostics {
		codes[diagnostic.Code] = append(codes[diagnostic.Code], diagnostic.Line)
	}
	if want := []int{5, 6, 7, 8}; r.Errors != len(want) || !slices.Equal(codes["ERA156"], want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
	if want := []int{9, 10, 11}; r.Warnings != len(want) || !slices.Equal(codes["ERA186"], want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestPrintButtonArgumentContracts(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nPRINTBUTTON \"label\"\nPRINTBUTTONC 1,2\nPRINTBUTTONLC \"label\",\"value\"\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA156" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{2, 3}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestColorArgumentContracts(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nSETCOLOR\nSETCOLOR 1,2\nSETBGCOLOR 1,2,\"wrong\"\nSETCOLOR -1,0,0\nSETCOLOR 0,256,0\nSETCOLOR 255\nSETBGCOLOR -1,256,0\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA156" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{2, 3, 4, 5, 6, 8, 8}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestSplitArgumentContracts(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIMS OUT,2\n#DIM USER_COUNT\n#DIM NUMERIC,2\n#DIMS TEXT_COUNT\nSPLIT \"a\",\",\"\nSPLIT 1,\",\",OUT\nSPLIT \"a\",\",\",1\nSPLIT \"a\",\",\",NUMERIC\nSPLIT \"a\",\",\",OUT,TEXT_COUNT\nSPLIT \"a\",\",\",OUT,USER_COUNT\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA156" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{6, 7, 8, 9, 10}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestSaveAndTimedInputArgumentContracts(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nSAVEDATA 1\nSAVEDATA \"bad\",\"description\"\nSAVEDATA 1,2\nTINPUT 1\nTINPUT 1,2,3,4\nTINPUTS 1,2\nTONEINPUTS 1,\"default\",3,\"message\",5,6\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA156" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if want := []int{2, 3, 4, 5, 6, 7}; r.Errors != len(want) || !slices.Equal(lines, want) {
		t.Fatalf("%+v", r.Diagnostics)
	}
}

func TestFixedCommandArgumentsCannotBeOmitted(t *testing.T) {
	source := "@MAIN\n#DIMS OUT,2\nBAR 1,,3\nPOWER RESULT,1,\nPRINTBUTTON ,1\nSETCOLOR 1,,3\nSPLIT \"a\",,OUT\nSAVEDATA 1,\nTINPUT 1,\n"
	result := analyzeSource(t, source, model.Config{})
	if result.Errors != 7 {
		t.Fatalf("%+v", result.Diagnostics)
	}
	for line := 3; line <= 9; line++ {
		if !hasDiagnostic(result, "ERA156", line) {
			t.Fatalf("missing ERA156 on line %d: %+v", line, result.Diagnostics)
		}
	}
}
