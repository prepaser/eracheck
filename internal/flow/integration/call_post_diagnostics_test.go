package integration

import (
	"path/filepath"
	"slices"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestCertifiedCallPostStateFeedsConditionProofs(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testGlobalFile), []byte("#DIM GLOBAL USER_G\n"), 0o600)
	source := `@SET_REF(USER_X)
#DIM REF USER_X
USER_X = 0
@SET_GLOBAL
USER_G = 0
@MAIN
#DIM USER_X
USER_X = 1
CALL SET_REF(USER_X)
IF USER_X != 0
ENDIF
USER_G = 1
CALL SET_GLOBAL
IF USER_G != 0
ENDIF
USER_X = 1
TRYCALL SET_REF(USER_X)
IF USER_X != 0
ENDIF
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(source), 0o600)

	r, err := AnalyzeWithOptions(d, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, r)
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA200" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if !slices.Equal(lines, []int{10, 14}) {
		t.Fatalf("ERA200 lines = %v, diagnostics = %#v", lines, r.Diagnostics)
	}
}

func TestCertifiedCallPostBoundsFeedNamedRangeFailure(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testGlobalFile), []byte("#DIM GLOBAL NUMBERS, 5\n"), 0o600)
	source := `@SET_RANGE(START, END)
#DIM REF START
#DIM REF END
START = 4
END = 6
@MAIN
#DIM START
#DIM END
CALL SET_RANGE(START, END)
PRINTV VARSETEX("NUMBERS", 0, 0, START, END)
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(source), 0o600)

	r, err := AnalyzeWithOptions(d, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA178" && diagnostic.Line == 10 {
			return
		}
	}
	t.Fatalf("missing call-post ERA178: %#v", r.Diagnostics)
}

func TestExactCharacterSlotFailuresRequireAuthenticatedFacts(t *testing.T) {
	d := t.TempDir()
	source := `@MAIN
#DIM USER_X
DELALLCHARA
USER_X = 0
ADDCOPYCHARA USER_X
@COPY_TEST
#DIM USER_X
DELALLCHARA
ADDVOIDCHARA
USER_X = 1
COPYCHARA 0, USER_X
COPYCHARA USER_X, 0
@SWAP_TEST
#DIM USER_X
DELALLCHARA
ADDVOIDCHARA
USER_X = 1
SWAPCHARA USER_X, 0
@NEGATIVE_TEST
#DIM USER_X
DELALLCHARA
ADDVOIDCHARA
USER_X = -1
ADDCOPYCHARA USER_X
@UNKNOWN_TEST
DELALLCHARA
ADDVOIDCHARA
COPYCHARA Y, 0
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(source), 0o600)

	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, r, "ERA156")
	var lines []int
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA156" {
			lines = append(lines, diagnostic.Line)
		}
	}
	if !slices.Equal(lines, []int{5, 11, 18, 24}) {
		t.Fatalf("ERA156 lines = %v, diagnostics = %#v", lines, r.Diagnostics)
	}
}

func TestCharacterSlotEvaluationOrder(t *testing.T) {
	for _, tc := range []struct{ command, code string }{
		{"COPYCHARA -1,1/USER_X", "ERA146"},
		{"DELCHARA USER_Y,1/USER_X", "ERA146"},
		{"ADDCOPYCHARA USER_Y,1/USER_X", "ERA156"},
	} {
		root := t.TempDir()
		source := "@MAIN\n#DIM USER_X\n#DIM USER_Y\nDELALLCHARA\nADDVOIDCHARA\nSKIPDISP 0\nUSER_X=0\nUSER_Y=2\n" + tc.command + "\nPRINTV 1/USER_X\nRETURN\n"
		mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
		r, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
		if err != nil || len(r.Diagnostics) != 1 || !hasDiagnostic(r, tc.code, 9) {
			t.Fatalf("%s: error=%v diagnostics=%+v", tc.command, err, r.Diagnostics)
		}
	}
}
