package integration

import (
	"fmt"
	"github.com/prepaser/eracheck/internal/model"
	"strings"
	"testing"
)

func TestShiftRuntime(t *testing.T) {
	for _, tc := range []struct {
		name, initial, op, count, expected string
	}{
		{"left wrap count", "1", "<<", "64", "1"},
		{"left count 65", "1", "<<", "65", "2"},
		{"left negative count", "1", "<<", "-1", "(-9223372036854775807-1)"},
		{"left overflow", "9223372036854775807", "<<", "1", "-2"},
		{"right wrap count", "5", ">>", "65", "2"},
		{"right negative count", "-8", ">>", "-63", "-4"},
		{"right sign extension", "-3", ">>", "-3", "-1"},
		{"count above 32 bits", "1", "<<", "4294967296", "1"},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			for _, assignment := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s/%s/assignment=%t", tc.name, engine, assignment), func(t *testing.T) {
					expression := fmt.Sprintf("(%s %s (%s))", tc.initial, tc.op, tc.count)
					lines := []oracleLine{{"", "@MAIN"}, {"", "#DIM USER_N"}}
					if assignment {
						lines = append(lines, oracleLine{"", "USER_N=" + tc.initial}, oracleLine{"", "USER_N " + tc.op + "= " + tc.count})
						expression = "USER_N"
					}
					lines = append(lines, oracleLine{"check", "PRINTV 1/(" + expression + "-(" + tc.expected + "))"}, oracleLine{"", "RETURN"})
					executionOracleCheck(t, lines, engine, false, false, []oracleDiagnostic{{"check", "ERA146"}})
				})
			}
		}
	}
}

func TestFormConstantShift(t *testing.T) {
	for _, tc := range []struct {
		expression, target string
	}{
		{"1 << 64", "USER_F_1"},
		{"5 >> 65", "USER_F_2"},
		{"(-8 >> -63) + 5", "USER_F_1"},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(engine+"/"+tc.expression, func(t *testing.T) {
				source := "@MAIN\nCALLFORM USER_F_{" + tc.expression + "}\nRETURN\n@USER_F_0\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed"})
				if len(result.Diagnostics) != 1 || result.Diagnostics[0].Code != "ERA100" || result.Diagnostics[0].Line != 2 || !strings.Contains(result.Diagnostics[0].Message, tc.target) {
					t.Fatalf("diagnostics = %+v, want undefined %s", result.Diagnostics, tc.target)
				}
			})
		}
	}
}
