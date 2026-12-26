package integration

import (
	"strings"
	"testing"
)

func TestRuntimeZeroDivisor(t *testing.T) {
	for _, tc := range []struct {
		name, body, divisor string
		want                bool
	}{
		{"stable reads", "USER_Y=0\nSIF ARG - ARG", "USER_Y", false},
		{"increment between reads", "USER_Y=0\nSIF ARG++ - ARG", "USER_Y", true},
		{"wrapped product", "USER_Y=0\nUSER_X=0x4000000000000000 * 4\nSIF USER_X != 0", "USER_Y", false},
		{"copied before overwrite", "USER_X=0\nUSER_Y=USER_X\nUSER_X=1", "USER_Y", true},
		{"source later zero", "USER_X=1\nUSER_Y=USER_X\nUSER_X=0", "USER_Y", false},
		{"copied expression", "USER_X=0\nUSER_Y=(USER_X+0)*1", "USER_Y", true},
		{"indexed result", "RESULT=0\nUSER_Y=RESULT:0\nRESULT=1", "USER_Y", true},
		{"copy chain", "USER_X=0\nUSER_Y=USER_X\nRESULT=USER_Y\nUSER_Y=1", "RESULT", true},
		{"copy back", "USER_X=0\nUSER_Y=USER_X\nUSER_X=1\nUSER_X=USER_Y", "USER_X", true},
		{"conditional copies", "RESULT=0\nUSER_Y=RESULT" + strings.Repeat("\nSIF ARG\nUSER_Y=RESULT", 20), "USER_Y", true},
		{"complementary writes", "USER_X=1\nSIF ARG\nUSER_X=0\nSIF !ARG:0\nUSER_X=0", "USER_X", true},
		{"correlated copy", "USER_X=2\nRESULT=2\nSIF ARG\nUSER_X=RESULT-1\nIF ARG\nRESULT=USER_X+1\nENDIF\nUSER_Y=RESULT", "USER_Y-2", true},
		{"empty true arm", "USER_X=1\nIF ARG\nELSEIF ARG\nUSER_X=0\nENDIF\nSIF !ARG\nUSER_X=0", "USER_X", false},
		{"unrelated writes", "USER_X=ARG\nSIF ARG\nUSER_X=0\nUSER_Y+=1\nUSER_Y=ARG:1", "USER_X", true},
		{"compound overwrite", "USER_X=ARG\nSIF ARG\nUSER_X=0\nUSER_X+=1", "USER_X", false},
		{"surviving path", "USER_X=ARG\nSIF ARG\nUSER_X=0\nIF ARG\nRETURN\nENDIF", "USER_X", true},
		{"contradictory guards", "USER_X=0\nSIF !ARG\nRETURN\nSIF !ARG", "USER_X", false},
		{"changed guard", "USER_X=1\nSIF ARG\nUSER_X=0\nARG:0=1\nSIF !ARG\nUSER_X=0", "USER_X", false},
		{"guard reset", "USER_X=1\nSIF ARG\nARG=0\nSIF !ARG\nUSER_X=0", "USER_X", true},
		{"overlapping guards", "USER_X=0\nSIF ARG<0\nUSER_X=1\nSIF ARG\nUSER_X=0", "USER_X", true},
		{"copy between increments", "USER_X=0\nSIF ARG++\nUSER_X=ARG\nSIF ARG++\nUSER_X=0", "USER_X", true},
		{"decrement in comparison", "USER_X=1\nSIF USER_X-- > 0\nUSER_Y=0", "USER_X", true},
		{"post-decrement", "USER_X=1\nSIF ARG--\nUSER_X=0\nSIF ARG == -1\nUSER_X=0", "USER_X", true},
		{"prefix wraps", "USER_X=1\nSIF ARG<0\nUSER_X=0\nSIF ++ARG>0\nUSER_X=0", "USER_X", false},
		{"different writers", "USER_X=0\nUSER_Y=USER_X\nSIF ARG\nUSER_Y=1", "USER_Y", false},
		{"copy after increment", "USER_X=0\nSIF USER_X++\nUSER_X+=1\nUSER_Y=USER_X", "USER_Y-1", true},
		{"SIF skip", "USER_X=0\nSIF USER_X++\nUSER_X+=1", "USER_X-1", true},
		{"SIF body", "USER_X=0\nSIF ++USER_X\nUSER_X+=1", "USER_X-2", true},
		{"SIF keeps side effect", "USER_X=0\nSIF USER_X--\nUSER_X-=1", "USER_X", false},
		{"SIF unknown", "USER_X=ARG\nSIF USER_X++\nUSER_X+=1", "USER_X-1", false},
		{"selected", "USER_X=1\nSELECTCASE USER_X\nCASE 1 TO 2\nUSER_Y=0\nCASEELSE\nUSER_Y=2\nENDSELECT", "USER_Y", true},
		{"default", "USER_X=4\nSELECTCASE USER_X\nCASE 0,1\nUSER_Y=2\nCASEELSE\nUSER_Y=0\nENDSELECT", "USER_Y", true},
		{"first match", "USER_X=1\nSELECTCASE USER_X\nCASE 1\nUSER_Y=2\nCASE 1 TO 2\nUSER_Y=0\nENDSELECT", "USER_Y", false},
	} {
		source := "@MAIN(ARG)\n#DIM USER_X\n#DIM USER_Y\n" + tc.body + "\nPRINTV 1/(" + tc.divisor + ")\nRETURN\n"
		result := analyzeSource(t, source, Options{})
		if hasDiagnostic(result, "ERA146", 5+strings.Count(tc.body, "\n")) != tc.want {
			t.Errorf("%s: %+v", tc.name, result.Diagnostics)
		}
	}
}

func TestBranchReadsBeforeInvalidOperand(t *testing.T) {
	result := analyzeSource(t, `@MAIN(ARG)
#DIM USER_X
USER_X=ARG
SIF ARG
USER_X=0
IF ARG
PRINTV 1/USER_X
ELSE
PRINTV 2/USER_X
ENDIF
RETURN
PRINTV (
`, Options{})
	if !hasDiagnostic(result, "ERA146", 7) || !hasDiagnostic(result, "ERA146", 9) || !hasDiagnostic(result, "ERA159", 12) {
		t.Fatalf("branch diagnostics: %+v", result.Diagnostics)
	}
}
