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

func TestAggregateSelectorsUsePostSetterValue(t *testing.T) {
	for _, call := range []string{
		`SUMARRAY(USER_ARRAY:USER_I, VARSETEX("USER_I", %d), 3)`,
		`MAXARRAY(USER_ARRAY:USER_I, VARSETEX("USER_I", %d), 3)`,
		`MINARRAY(USER_ARRAY:USER_I, VARSETEX("USER_I", %d), 3)`,
		`MATCH(USER_ARRAY:USER_I, 0, VARSETEX("USER_I", %d), 3)`,
		`INRANGEARRAY(USER_ARRAY:USER_I, 0, 1, VARSETEX("USER_I", %d), 3)`,
	} {
		for _, final := range []int{0, 3} {
			t.Run(fmt.Sprintf(call, final), func(t *testing.T) {
				source := "@MAIN\n#DIM USER_ARRAY, 3\n#DIM USER_I\n#DIM USER_N\nUSER_I = 3\nUSER_N = " + fmt.Sprintf(call, final) + "\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: testEngineEM})
				assertNoUnexpectedErrors(t, result, "ERA138")
				if got := hasDiagnostic(result, "ERA138", 6); got != (final == 3) {
					t.Fatalf("ERA138 = %v for selector %d: %#v", got, final, result.Diagnostics)
				}
			})
		}
	}
}

func TestAbstractArrayBoundsRequireCertainEvaluation(t *testing.T) {
	s := `@MAIN
#DIM USER_ARRAY, 2
#DIM USER_I
#DIM GUARD
USER_I = 3
GUARD = 0
IF GUARD && USER_ARRAY:USER_I
ENDIF
IF !GUARD || USER_ARRAY:USER_I
ENDIF
GUARD = RAND:2
IF GUARD && USER_ARRAY:USER_I
ENDIF
IF GUARD ? USER_ARRAY:USER_I # 0
ENDIF
GUARD = 1
IF GUARD && USER_ARRAY:USER_I
ENDIF
@TEST_TERNARY
#DIM USER_ARRAY, 2
#DIM USER_I
#DIM GUARD
USER_I = 3
GUARD = 1
IF GUARD ? USER_ARRAY:USER_I # 0
ENDIF
@TEST_DIRECT
#DIM USER_ARRAY, 2
#DIM USER_I
USER_I = 3
IF USER_ARRAY:USER_I
ENDIF
`
	r := analyzeMain(t, []byte(s), 0o644, Options{})
	assertNoUnexpectedErrors(t, r, "ERA138")
	lines := diagnosticLines(r.Diagnostics, "ERA138")
	if want := []int{17, 25, 31}; !slices.Equal(lines, want) {
		t.Fatalf("ERA138 lines = %v, want %v: %+v", lines, want, r.Diagnostics)
	}
}

func TestAbstractArrayBoundsCheckAlwaysEvaluatedOperands(t *testing.T) {
	d := t.TempDir()
	if err := os.Mkdir(filepath.Join(d, "CSV"), 0o755); err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, filepath.Join(d, "CSV", testVariableSizeFile), []byte("CFLAG,100\n"), 0o644)
	s := `@MAIN
#DIM USER_ARRAY, 2
#DIM USER_I
USER_I = 3
IF USER_ARRAY:USER_I + 1
ENDIF
@TEST_OR
#DIM USER_ARRAY, 2
#DIM USER_I
USER_I = 3
IF 0 || USER_ARRAY:USER_I
ENDIF
@TEST_NAND
#DIM USER_ARRAY, 2
#DIM USER_I
USER_I = 3
IF 1 !& USER_ARRAY:USER_I
ENDIF
@TEST_OTHER
#DIM USER_ARRAY, 2
#DIM USER_I
USER_I = 3
PRINTL USER_ARRAY:USER_I
ASSERT USER_ARRAY:USER_I
USER_I = 1000000
IF CFLAG:0:USER_I
ENDIF
`
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0o644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, r, "ERA138")
	lines := diagnosticLines(r.Diagnostics, "ERA138")
	if want := []int{5, 11, 17, 26}; !slices.Equal(lines, want) {
		t.Fatalf("ERA138 lines = %v, want %v: %+v", lines, want, r.Diagnostics)
	}
}

func TestBoundsOnEveryReachingPath(t *testing.T) {
	for _, tc := range []struct {
		body string
		want bool
	}{
		{"SIF ARG<0\nPRINTV VALUES:ARG:0", true},
		{"SIF ARG>=2\nPRINTV VALUES:ARG:0", true},
		{"USER_X=2\nSIF ARG\nUSER_X=3\nPRINTV VALUES:USER_X:0", true},
		{"USER_X=-1\nSIF ARG\nUSER_X=2\nPRINTV VALUES:USER_X:0", true},
		{"IF ARG\nUSER_X=2\nUSER_Y=0\nELSE\nUSER_X=0\nUSER_Y=3\nENDIF\nVALUES:USER_X:USER_Y=0", true},
		{"IF ARG\nUSER_X=2\nUSER_Y=0\nELSE\nUSER_X=0\nUSER_Y=2\nENDIF\nPRINTV VALUES:USER_X:USER_Y", false},
	} {
		source := "@MAIN(ARG)\n#DIM VALUES,2,3\n#DIM USER_X\n#DIM USER_Y\n" + tc.body + "\nRETURN\n"
		result := analyzeSource(t, source, Options{})
		if hasDiagnostic(result, "ERA138", 5+strings.Count(tc.body, "\n")) != tc.want {
			t.Errorf("%s: %+v", tc.body, result.Diagnostics)
		}
	}
}
