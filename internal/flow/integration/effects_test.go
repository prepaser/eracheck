package integration

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestKnownFunctionEffectsPreserveUnrelatedDivisionProof(t *testing.T) {
	dir := t.TempDir()
	source := `@TOUCH_GLOBAL
GLOBVAR = 1
RETURN
@PROVEN
#DIM USER_X
#DIM USER_A, 1
USER_X = 0
CALL TOUCH_GLOBAL
IF USER_X
PRINTL impossible
ENDIF
IF FLAG:0
PRINTV 1 / USER_X
ELSE
PRINTV USER_A:(USER_X + 2)
ENDIF
@UNKNOWN
#DIM USER_X
#DIM USER_A, 1
USER_X = 0
CALLFORM UNKNOWN_{TARGET}
IF USER_X
PRINTL maybe
ENDIF
PRINTV 1 / USER_X
PRINTV USER_A:(USER_X + 2)
`
	if err := os.WriteFile(filepath.Join(dir, testGlobalFile), []byte("#DIM GLOBVAR\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, testMainFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result, "ERA146", "ERA138")
	codes := map[string][]int{}
	for _, diagnostic := range result.Diagnostics {
		codes[diagnostic.Code] = append(codes[diagnostic.Code], diagnostic.Line)
	}
	if len(codes["ERA146"]) != 1 || codes["ERA146"][0] != 13 ||
		len(codes["ERA138"]) != 1 || codes["ERA138"][0] != 15 {
		t.Fatalf("codes = %v, diagnostics = %#v", codes, result.Diagnostics)
	}
	foundCondition := false
	for _, line := range codes["ERA200"] {
		foundCondition = foundCondition || line == 9
		if line >= 22 {
			t.Fatalf("unknown call produced ERA200 at line %d: %#v", line, result.Diagnostics)
		}
	}
	if !foundCondition {
		t.Fatalf("summary-preserved condition was not reported: %#v", result.Diagnostics)
	}
}

func TestNonReturningSummaryFeedsUnreachableDiagnostic(t *testing.T) {
	dir := t.TempDir()
	source := `@STOP
QUIT
@MAIN
CALL STOP
PRINTL never
@RETURNS
RETURN
@LIVE
CALL RETURNS
PRINTL live
`
	if err := os.WriteFile(filepath.Join(dir, testMainFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	var unreachable []int
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" {
			unreachable = append(unreachable, diagnostic.Line)
		}
	}
	if len(unreachable) != 1 || unreachable[0] != 5 {
		t.Fatalf("unreachable = %v, diagnostics = %#v", unreachable, result.Diagnostics)
	}
}

func TestNonReturningArgumentCallStopsContinuation(t *testing.T) {
	dir := t.TempDir()
	source := `@STOP
#FUNCTION
QUIT
@SINK(ARG)
RETURN
@MAIN
CALL SINK(STOP())
PRINTL never
`
	if err := os.WriteFile(filepath.Join(dir, testMainFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" && diagnostic.Line == 8 {
			return
		}
	}
	t.Fatalf("non-returning argument did not stop continuation: %#v", result.Diagnostics)
}

func TestFunctionCallBoundarySuppressesUncertifiedCharacterFailure(t *testing.T) {
	dir := t.TempDir()
	source := `@PURE
RETURN
@PROVEN
DELALLCHARA
CALL PURE
DELCHARA 0
@VALID
DELALLCHARA
ADDVOIDCHARA
CALL PURE
DELCHARA 0
@UNKNOWN
DELALLCHARA
CALLFORM UNKNOWN_{TARGET}
DELCHARA 0
`
	if err := os.WriteFile(filepath.Join(dir, testMainFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	var failures []int
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA156" {
			failures = append(failures, diagnostic.Line)
		}
	}
	if !slices.Equal(failures, []int{6}) {
		t.Fatalf("failures = %v, diagnostics = %#v", failures, result.Diagnostics)
	}
}

func TestFunctionEffectsPreserveLiteralResourceState(t *testing.T) {
	dir := t.TempDir()
	source := `@PURE
RETURN
@PROVEN
MAP_RELEASE "missing"
CALL PURE
IF MAP_EXIST("missing")
PRINTL never
ENDIF
@UNKNOWN
MAP_RELEASE "dynamic"
CALLFORM UNKNOWN_{TARGET}
IF MAP_EXIST("dynamic")
PRINTL maybe
ENDIF
`
	if err := os.WriteFile(filepath.Join(dir, testMainFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	var conditions []int
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" && strings.HasPrefix(diagnostic.Message, "condition is provably") {
			conditions = append(conditions, diagnostic.Line)
		}
	}
	if len(conditions) != 1 || conditions[0] != 6 {
		t.Fatalf("conditions = %v, diagnostics = %#v", conditions, result.Diagnostics)
	}
}

func TestUncertifiedFormEffectsDoNotParticipateInCallerSummary(t *testing.T) {
	dir := t.TempDir()
	source := `@MUTATE(USER_ARG)
#DIM REF USER_ARG
USER_ARG = 1
@WRAP(USER_ARG)
#DIM REF USER_ARG
#DIMS USER_TARGET
USER_TARGET '= "MUTATE"
CALLFORM %USER_TARGET%(USER_ARG)
@MAIN
#DIM USER_X
#DIM USER_Y
USER_X = 0
USER_Y = 0
CALL WRAP(USER_X)
IF USER_Y
PRINTL never
ENDIF
@UNKNOWN
#DIM USER_X
#DIM USER_Y
USER_X = 0
USER_Y = 0
CALLFORM MISSING_{TARGET}(USER_X)
IF USER_Y
PRINTL maybe
ENDIF
`
	if err := os.WriteFile(filepath.Join(dir, testMainFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	proven := map[int]bool{}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" {
			proven[diagnostic.Line] = true
		}
	}
	if proven[15] || proven[25] {
		t.Fatalf("ERA200 lines = %v, diagnostics = %#v", proven, result.Diagnostics)
	}
}

func TestExactLeafRefValueFeedsExistingRuntimeDiagnostics(t *testing.T) {
	dir := t.TempDir()
	source := `@ZERO(USER_ARG)
#DIM REF USER_ARG
USER_ARG = 0
@PROVEN
#DIM USER_X
#DIM USER_A, 1
USER_X = 4
CALL ZERO(USER_X)
IF FLAG:0
PRINTV 1 / USER_X
ELSE
PRINTV USER_A:(USER_X + 2)
ENDIF
@UNKNOWN
#DIM USER_X
#DIM USER_A, 1
USER_X = 4
CALLFORM MISSING_{TARGET}(USER_X)
PRINTV 1 / USER_X
PRINTV USER_A:(USER_X + 2)
`
	if err := os.WriteFile(filepath.Join(dir, testMainFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result, "ERA146", "ERA138")
	codes := map[string][]int{}
	for _, diagnostic := range result.Diagnostics {
		codes[diagnostic.Code] = append(codes[diagnostic.Code], diagnostic.Line)
	}
	if fmt.Sprint(codes["ERA146"]) != "[10]" || fmt.Sprint(codes["ERA138"]) != "[12]" {
		t.Fatalf("codes = %v, diagnostics = %#v", codes, result.Diagnostics)
	}
}

func TestCertifiedElementAndGlobalPostStateFeedExistingDiagnostics(t *testing.T) {
	for _, callee := range []string{"SET", "MAYBE"} {
		for _, target := range []string{"USER_A:1", "USER_G:0"} {
			t.Run(callee+"/"+target, func(t *testing.T) {
				dir := t.TempDir()
				if err := os.WriteFile(filepath.Join(dir, testGlobalFile), []byte("#DIM GLOBAL USER_G, 2\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				source := `@SET(USER_ARG)
#DIM REF USER_ARG
USER_ARG:1 = 0
USER_G:0 = 0
@MAYBE(USER_ARG)
#DIM REF USER_ARG
SIF FLAG:0
USER_ARG:1 = 0
SIF FLAG:0
USER_G:0 = 0
@MAIN
#DIM USER_A, 2
USER_A:1 = 4
USER_G:0 = 4
CALL ` + callee + `(USER_A)
PRINTV 1 / ` + target + "\n"
				if err := os.WriteFile(filepath.Join(dir, testMainFile), []byte(source), 0o600); err != nil {
					t.Fatal(err)
				}
				result, err := Analyze(dir)
				if err != nil {
					t.Fatal(err)
				}
				assertNoUnexpectedErrors(t, result, "ERA146")
				if got := hasDiagnostic(result, "ERA146", 16); got != (callee == "SET") {
					t.Fatalf("ERA146=%v: %#v", got, result.Diagnostics)
				}
			})
		}
	}
}

func TestConditionalRefValueRequiresEveryPath(t *testing.T) {
	dir := t.TempDir()
	source := `@ZERO(USER_ARG)
#DIM REF USER_ARG
IF FLAG:0
USER_ARG = 0
ELSE
USER_ARG = 0
ENDIF
@MAYBE(USER_ARG)
#DIM REF USER_ARG
IF FLAG:0
USER_ARG = 0
ENDIF
@PROVEN
#DIM USER_X
USER_X = 4
CALL ZERO(USER_X)
PRINTV 1 / USER_X
@UNKNOWN
#DIM USER_X
USER_X = 4
CALL MAYBE(USER_X)
PRINTV 1 / USER_X
`
	if err := os.WriteFile(filepath.Join(dir, testMainFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result, "ERA146")
	proven := map[int]bool{}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA146" {
			proven[diagnostic.Line] = true
		}
	}
	if !proven[17] || proven[22] {
		t.Fatalf("ERA146 lines = %v, diagnostics = %#v", proven, result.Diagnostics)
	}
}

func TestResourceMethodCallInvalidatesStoredResourceState(t *testing.T) {
	dir := t.TempDir()
	source := `@MAIN
MAP_RELEASE "missing"
PRINTV MAP_CREATE("other")
IF MAP_EXIST("missing")
PRINTL maybe
ENDIF
`
	if err := os.WriteFile(filepath.Join(dir, testMainFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" && diagnostic.Line == 4 {
			t.Fatalf("resource mutation retained an unrelated resource fact: %#v", result.Diagnostics)
		}
	}
}

func TestUnrelatedResourceMutationPreservesDefiniteCondition(t *testing.T) {
	dir := t.TempDir()
	source := `@MAIN
DT_RELEASE("missing")
PRINTV MAP_CREATE("map")
IF DT_EXIST("missing")
PRINTL unreachable
ENDIF
`
	if err := os.WriteFile(filepath.Join(dir, testMainFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" && diagnostic.Line == 4 {
			return
		}
	}
	t.Fatalf("missing condition proof: %#v", result.Diagnostics)
}

func TestUnknownCallDiscardsResourceConditionProof(t *testing.T) {
	dir := t.TempDir()
	source := `@MAIN
DT_RELEASE("missing")
CALL UNKNOWN
IF DT_EXIST("missing")
PRINTL maybe
ENDIF
`
	if err := os.WriteFile(filepath.Join(dir, testMainFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" && diagnostic.Line == 4 {
			t.Fatalf("unknown call retained resource proof: %#v", result.Diagnostics)
		}
	}
}
