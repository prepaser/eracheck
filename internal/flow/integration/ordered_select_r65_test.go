package integration

import (
	"fmt"
	"testing"
)

func TestOrderedSelectFirstFailure(t *testing.T) {
	for _, test := range []struct {
		name, expression, code, site string
		initial                      int
	}{
		{"failure", "(--USER_N)+1/USER_N", "ERA146", "select", 1},
		{"completion", "(--USER_N)+1/USER_N", "ERA146", "tail", 2},
		{"short circuit", "0&&((--USER_N)+1/USER_N)", "ERA146", "tail", 1},
		{"invalid domain", "(--USER_N)+SQRT(USER_N)", "ERA178", "select", 0},
		{"valid domain", "(--USER_N)+SQRT(USER_N)", "ERA146", "tail", 1},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			for _, reduction := range []string{"NO", "YES"} {
				t.Run(fmt.Sprintf("%s/%s/%s", test.name, engine, reduction), func(t *testing.T) {
					lines := []oracleLine{
						{"", "@MAIN"}, {"", "#DIM USER_N"}, {"", "#DIM USER_Z"},
						{"", "SKIPDISP 0"}, {"", fmt.Sprintf("USER_N=%d", test.initial)},
						{"select", "SELECTCASE " + test.expression}, {"", "CASE 0"},
						{"", "PRINTL selected"}, {"", "CASEELSE"}, {"", "PRINTL other"},
						{"", "ENDSELECT"}, {"", "USER_Z=0"}, {"tail", "PRINTV 1/USER_Z"}, {"", "RETURN"},
					}
					executionOracleCheckMode(t, lines, engine, false, false, reduction, []oracleDiagnostic{{test.site, test.code}})
				})
			}
		}
	}
}
