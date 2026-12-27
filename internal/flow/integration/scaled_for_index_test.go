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
