package integration

import (
	"fmt"
	"testing"
)

func TestOrderedAssignmentResult(t *testing.T) {
	for _, tc := range []struct {
		name, read, expr string
		initial          int
		zero             bool
	}{
		{"postfix", "USER_Z", "USER_X++", 0, true},
		{"prefix", "USER_Z", "++USER_X", -1, true},
		{"postfix control", "USER_Z", "USER_X++", 1, false},
		{"prefix control", "USER_Z", "++USER_X", 0, false},
		{"nested", "USER_Z", "(USER_X++)-(USER_X++)+1", 0, true},
		{"two inputs", "USER_Z", "(USER_X++)+USER_Y", -1, true},
		{"two mutations", "USER_Z", "(USER_X++)-(USER_Y++)+2", -1, true},
		{"conditional", "USER_Z", "USER_X++ ? USER_X # USER_X", 0, false},
		{"postfix minus", "USER_X", "-(USER_X++)", -2, true},
		{"multiple inputs", "USER_X", "(USER_X++)+(USER_Y++)", -1, true},
		{"conditional mutation", "USER_X", "USER_Y++ ? USER_X++ # USER_X++", -1, true},
		{"known other selector", "USER_X", "(USER_Y ? USER_X # (--USER_X)) !& ((USER_X++) == 0)", 0, true},
		{"known other mutation", "USER_X", "((USER_X < USER_X) >> 0) & (((++USER_Y) && (++USER_X)) / 2)", -1, true},
		{"control", "USER_X", "(USER_X++)+(USER_Y++)", 0, false},
		{"mixed case owner", "USER_X", "(--USER_X)&&0", 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lines := []oracleLine{
				{"", "@Test(ARG)"}, {"", "#DIM USER_X"}, {"", "#DIM USER_Y"},
				{"", "#DIM USER_Z"}, {"", "#DIM USER_SENTINEL"}, {"", "SKIPDISP 0"}, {"", "USER_Y=1"},
				{"", fmt.Sprintf("USER_X=%d", tc.initial)}, {"", "USER_Z=" + tc.expr},
				{"failure", "PRINTV 1/" + tc.read}, {"", "USER_SENTINEL=0"},
				{"sentinel", "PRINTV 1/USER_SENTINEL"}, {"", "RETURN"},
			}
			want := []oracleDiagnostic{{"failure", "ERA146"}}
			if !tc.zero {
				want = []oracleDiagnostic{{"sentinel", "ERA146"}}
			}
			executionOracleCheck(t, lines, "emuera-em", false, false, want)
		})
	}
}
