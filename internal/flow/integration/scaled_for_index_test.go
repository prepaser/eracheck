package integration

import (
	"fmt"
	"strings"
	"testing"
)

func TestScaledForIndex(t *testing.T) {
	cases := []struct {
		bounds, index string
		bad           bool
	}{
		{"0,3", "2*USER_I", true},
		{"0,2", "2*USER_I", false},
		{"0,3", "-2*USER_I", true},
		{"0,3", "2*USER_I+1", true},
		{"0,3", "USER_I<<1", true},
		{"0,3", "USER_I*3-USER_I", true},
		{"2,-1,-1", "2*USER_I", true},
	}
	var source strings.Builder
	want := map[int]bool{}
	line := 1
	for i, tc := range cases {
		fmt.Fprintf(&source, "@CASE_%d\n#DIM DYNAMIC USER_I\n#DIM VALUES,3\nFOR USER_I,%s\nPRINTV VALUES:(%s)\nNEXT\nRETURN\n", i, tc.bounds, tc.index)
		want[line+4] = tc.bad
		line += 7
	}
	assertExecutedRangeOracle(t, source.String(), want)
}

func TestScaledForGuardAndExit(t *testing.T) {
	source := `@GUARD
#DIM DYNAMIC USER_I
#DIM VALUES,3
FOR USER_I,0,3
IF USER_I==2
PRINTV VALUES:(2*USER_I)
ENDIF
NEXT
RETURN
@EXIT
#DIM DYNAMIC USER_I
#DIM VALUES,3
FOR USER_I,0,3
SIF USER_I==2
BREAK
PRINTV VALUES:(2*USER_I)
NEXT
RETURN
`
	assertExecutedRangeOracle(t, source, map[int]bool{6: true, 16: false})
}

func TestScaledForStrideGuard(t *testing.T) {
	source := `@ODD
#DIM DYNAMIC USER_I
#DIM VALUES,2
FOR USER_I,1,6,2
IF USER_I%2==1
PRINTV VALUES:(2*USER_I)
ENDIF
NEXT
RETURN
@EVEN
#DIM DYNAMIC USER_I
#DIM VALUES,2
FOR USER_I,1,6,2
IF USER_I%2==0
PRINTV VALUES:(2*USER_I)
ENDIF
NEXT
RETURN
`
	result, audit := analyzeAllAudits(t, source)
	var seen []string
	for _, d := range result.Diagnostics {
		if d.Code == "ERA138" || d.Code == "ERA164" {
			seen = append(seen, fmt.Sprintf("%d:%s", d.Line, d.Code))
		}
	}
	if len(seen) != 1 || seen[0] != "6:ERA164" {
		t.Fatalf("index diagnostics = %v", seen)
	}
	var suppressed bool
	for _, outcome := range audit.ProofOutcomes {
		if outcome.Line == 6 && outcome.Code == "ERA138" && outcome.Status == "emitted" {
			t.Fatalf("suppressed index was audited as emitted: %+v", outcome)
		}
		if outcome.Line == 6 && outcome.Reason == "duplicate" && outcome.Status == "suppressed" {
			suppressed = true
		}
	}
	if !suppressed {
		t.Fatal("duplicate index was not recorded as suppressed")
	}
}

func TestScaledForFirstInvalidOperand(t *testing.T) {
	for _, tc := range []struct {
		bounds string
		a, b   int
		want   string
	}{
		{"0,3", 3, 2, "USER_B"},
		{"0,5,2", 3, 2, "USER_A"},
		{"2,-1,-1", 10, 2, "USER_B"},
	} {
		source := fmt.Sprintf("@MAIN\n#DIM DYNAMIC USER_I\n#DIM USER_A,%d\n#DIM USER_B,%d\nFOR USER_I,%s\nPRINTV USER_A:(2*USER_I)+USER_B:(2*USER_I)\nNEXT\nRETURN\n", tc.a, tc.b, tc.bounds)
		result := analyzeMain(t, []byte(source), 0o644, Options{})
		var seen []string
		for _, d := range result.Diagnostics {
			if d.Code == "ERA138" || d.Code == "ERA164" {
				seen = append(seen, d.Message)
			}
		}
		if len(seen) != 1 || !strings.Contains(seen[0], tc.want) {
			t.Errorf("FOR %s: got %v, want %s", tc.bounds, seen, tc.want)
		}
	}
}
