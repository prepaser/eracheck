package integration

import (
	"fmt"
	"strings"
	"testing"
)

func TestOrderedRepeatedScalarWrites(t *testing.T) {
	for _, tc := range []struct {
		name, command string
	}{
		{"print", "PRINTV ++USER_N,++USER_N"},
		{"separate prints", "PRINTV ++USER_N\nPRINTV ++USER_N"},
		{"nested", "PRINTV (++USER_N)+(++USER_N)"},
		{"format", "PRINTFORM {++USER_N}{++USER_N}"},
		{"power", "POWER USER_Q,++USER_N,++USER_N"},
		{"compound", "USER_Q+=(++USER_N)+(++USER_N)"},
		{"batch", "USER_A:0=++USER_N,++USER_N"},
		{"conditional", "PRINTV 1?(++USER_N)#(++USER_N)"},
		{"logical", "PRINTV 1&&(++USER_N)"},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(fmt.Sprintf("%s/%s", tc.name, engine), func(t *testing.T) {
				start := -2
				if tc.name == "conditional" || tc.name == "logical" {
					start = -1
				}
				lines := []oracleLine{{"", "@MAIN"}, {"", "#DIM USER_N"}, {"", "#DIM USER_Q"}, {"", "#DIM USER_A,4"}, {"", "#DIM USER_Z"},
					{"", "SKIPDISP 0"}, {"", "USER_Q=1"}, {"", fmt.Sprintf("USER_N=%d", start)}}
				for line := range strings.SplitSeq(tc.command, "\n") {
					lines = append(lines, oracleLine{"", line})
				}
				lines = append(lines, oracleLine{"failure", "PRINTV 1/USER_N"}, oracleLine{"", "USER_Z=0"},
					oracleLine{"sentinel", "PRINTV 1/USER_Z"}, oracleLine{"", "RETURN"})
				executionOracleCheck(t, lines, engine, false, false, []oracleDiagnostic{{"failure", "ERA146"}})
			})
		}
	}
}

func TestDataTableSequentialDefaultWrites(t *testing.T) {
	lines := []oracleLine{
		{"", "@MAIN"}, {"", "#DIM USER_N"}, {"", "#DIM USER_Z"}, {"", "SKIPDISP 0"},
		{"", `DT_RELEASE "d"`}, {"", `DT_CREATE "d"`},
		{"", "USER_N=2"}, {"", `DT_COLUMN_OPTIONS "d","id",DEFAULT,--USER_N`},
		{"", `DT_COLUMN_OPTIONS "d","id",DEFAULT,--USER_N`},
		{"failure", "PRINTV 1/USER_N"}, {"", "USER_Z=0"},
		{"sentinel", "PRINTV 1/USER_Z"}, {"", "RETURN"},
	}
	executionOracleCheck(t, lines, "emuera-em", false, false, []oracleDiagnostic{{"failure", "ERA146"}})
}

func TestOrderedSystemSlots(t *testing.T) {
	for _, target := range []string{"LOCAL", "RESULT", "LOCAL:0", "FLAG:0"} {
		for _, initial := range []int{1, 2} {
			for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
				t.Run(fmt.Sprintf("%s/%d/%s", target, initial, engine), func(t *testing.T) {
					lines := []oracleLine{
						{"", "@MAIN"}, {"", "#DIM USER_Z"}, {"", "SKIPDISP 0"},
						{"", fmt.Sprintf("%s=%d", target, initial)},
						{"failure", fmt.Sprintf("PRINTV (--%s)+1/%s", target, target)},
						{"", "USER_Z=0"}, {"sentinel", "PRINTV 1/USER_Z"}, {"", "RETURN"},
					}
					want := []oracleDiagnostic{{"failure", "ERA146"}}
					if initial == 2 {
						want = []oracleDiagnostic{{"sentinel", "ERA146"}}
					}
					executionOracleCheck(t, lines, engine, false, false, want)
				})
			}
		}
	}
}

func TestOrderedLocalSlotWithDeclaredSize(t *testing.T) {
	for _, target := range []string{"LOCAL", "LOCAL:0", "LOCAL@MAIN", "LOCAL@MAIN:0"} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(target+"/"+engine, func(t *testing.T) {
				lines := []oracleLine{
					{"", "@MAIN"}, {"", "#LOCALSIZE 2"}, {"", "#DIM USER_Z"}, {"", "SKIPDISP 0"},
					{"", target + "=1"}, {"failure", "PRINTV (--" + target + ")+1/" + target},
					{"", "USER_Z=0"}, {"sentinel", "PRINTV 1/USER_Z"}, {"", "RETURN"},
				}
				executionOracleCheck(t, lines, engine, false, false, []oracleDiagnostic{{"failure", "ERA146"}})
			})
		}
	}
}

func TestOrderedRemoteLocalSlot(t *testing.T) {
	for _, target := range []string{"LOCAL@OTHER", "LOCAL@OTHER:0"} {
		for _, initial := range []int{1, 2} {
			for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
				t.Run(fmt.Sprintf("%s/%d/%s", target, initial, engine), func(t *testing.T) {
					lines := []oracleLine{
						{"", "@MAIN"}, {"", "#LOCALSIZE 2"}, {"", "#DIM USER_Z"}, {"", "SKIPDISP 0"},
						{"", fmt.Sprintf("%s=%d", target, initial)},
						{"failure", fmt.Sprintf("PRINTV (--%s)+1/%s", target, target)},
						{"", "USER_Z=0"}, {"sentinel", "PRINTV 1/USER_Z"}, {"", "RETURN"},
						{"", "@OTHER"}, {"", "#LOCALSIZE 3"}, {"", "RETURN"},
					}
					want := []oracleDiagnostic{{"failure", "ERA146"}}
					if initial == 2 {
						want = []oracleDiagnostic{{"sentinel", "ERA146"}}
					}
					executionOracleCheck(t, lines, engine, false, false, want)
				})
			}
		}
	}
}
