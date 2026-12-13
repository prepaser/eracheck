package integration

import (
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"

	"path/filepath"
	"testing"
)

func TestConditionalReturnsKeepLoopReachableWithoutSpeculativeRangeWarning(t *testing.T) {
	const source = `@RANGE_LOOKUP_A(ARG)
#FUNCTION
#DIM TARGET_LIST, 5 = 50, 124, 130, 132, 133
#DIM TOTAL_COUNT
TOTAL_COUNT = ARG
SIF TOTAL_COUNT == 1
RETURNF 0
SIF ARG == 2
RETURNF 1
FOR COUNT, 0, 6
SIF CFLAG:(TARGET_LIST:COUNT):POSITION == CFLAG:MASTER:POSITION
RETURNF TARGET_LIST:COUNT
NEXT
RETURNF 0
@RANGE_LOOKUP_B(ARG)
#FUNCTION
#DIM TARGET_LIST, 5 = 50, 124, 130, 132, 133
#DIM TOTAL_COUNT
RETURNF 0
FOR COUNT, 0, 6
SIF CFLAG:(TARGET_LIST:COUNT):POSITION == CFLAG:MASTER:POSITION
RETURNF TARGET_LIST:COUNT
NEXT
RETURNF 0
`
	result := analyzeLoopSummaryFixture(t, source)
	if hasDiagnostic(result, "ERA164", 11) {
		t.Fatalf("unknown SIF/RETURN loop state produced an unproved range warning: %+v", result.Diagnostics)
	}
	if hasDiagnostic(result, "ERA200", 11) {
		t.Fatalf("conditional early returns incorrectly made the loop dead: %+v", result.Diagnostics)
	}
	if hasDiagnostic(result, "ERA164", 20) {
		t.Fatalf("unconditional RETURNF produced a range warning for dead code: %+v", result.Diagnostics)
	}
	if !hasDiagnostic(result, "ERA200", 20) {
		t.Fatalf("unconditional RETURNF did not preserve dead-code reporting: %+v", result.Diagnostics)
	}
}

func TestConditionalIndexTernaryDoesNotWarnForUnselectedNegativeIndex(t *testing.T) {
	const source = `@MAIN
#DIM CONST LOOP_LIMIT = 10
#DIM ARRAY_VALUES, 10
#DIM L_I
#DIM L_T
FOR L_I, -1, LOOP_LIMIT
L_T = (L_I == -1) ? TFLAG:PRIMARY_TARGET # ARRAY_VALUES:L_I
NEXT
`
	result := analyzeLoopSummaryFixture(t, source)
	if hasDiagnostic(result, "ERA164", 7) {
		t.Fatalf("ternary applied -1 to the unselected array arm: %+v", result.Diagnostics)
	}
}

func TestForContinueOnlySkipsStatementsThatFollowIt(t *testing.T) {
	for _, test := range []struct {
		name, body string
		line       int
		want       bool
	}{
		{name: "before access", body: "SIF I < 0\nCONTINUE\nVALUES:I = 0", line: 6, want: false},
		{name: "after access", body: "VALUES:I = 0\nSIF I < 0\nCONTINUE", line: 4, want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := "@MAIN\n#DIM VALUES, 4\nFOR I, -1, 4\n" + test.body + "\nNEXT\n"
			result := analyzeLoopSummaryFixture(t, source)
			got := hasDiagnostic(result, "ERA164", test.line)
			if got != test.want {
				t.Fatalf("ERA164=%t, want %t: %+v", got, test.want, result.Diagnostics)
			}
		})
	}
}

func analyzeLoopSummaryFixture(t *testing.T, source string) flowreport.Result {
	t.Helper()
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o644)
	result, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	return result
}
