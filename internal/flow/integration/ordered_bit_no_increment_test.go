package integration

import (
	"fmt"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestBitUpdatesBeforeLaterOperand(t *testing.T) {
	for _, tc := range []struct {
		command string
		initial int
		operand string
		failure bool
	}{
		{"CLEARBIT", 1, "1/USER_N", true},
		{"SETBIT", 0, "1/USER_N", false},
		{"SETBIT", 0, "1/(USER_N-1)", true},
		{"INVERTBIT", 0, "1/(USER_N-1)", true},
		{"INVERTBIT", 1, "1/USER_N", true},
		{"CLEARBIT", 1, "1/(USER_N+1)", false},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			for _, reduction := range []string{"NO", "YES"} {
				t.Run(fmt.Sprintf("%s/%d/%s/%s/%s", tc.command, tc.initial, tc.operand, engine, reduction), func(t *testing.T) {
					lines := []oracleLine{
						{"", "@MAIN"}, {"", "#DIM USER_N"}, {"", "#DIM USER_Z"}, {"", "SKIPDISP 0"},
						{"", fmt.Sprintf("USER_N=%d", tc.initial)}, {"operation", tc.command + " USER_N,0," + tc.operand},
						{"", "USER_Z=0"}, {"sentinel", "PRINTV 1/USER_Z"}, {"", "RETURN"},
					}
					site := "sentinel"
					if tc.failure {
						site = "operation"
					}
					executionOracleCheckMode(t, lines, engine, false, false, reduction, []oracleDiagnostic{{site, "ERA146"}})
				})
			}
		}
	}
}

func TestBitRangeFailureStopsEvaluation(t *testing.T) {
	for _, tc := range []struct {
		command string
		bits    string
		value   int
		want    []oracleDiagnostic
	}{
		{"SETBIT", "USER_B", 64, []oracleDiagnostic{{"operation", "ERA156"}}},
		{"CLEARBIT", "USER_B", -1, []oracleDiagnostic{{"operation", "ERA156"}}},
		{"INVERTBIT", "0,USER_B", 64, []oracleDiagnostic{{"operation", "ERA156"}}},
		{"SETBIT", "USER_B,1/USER_B", 0, []oracleDiagnostic{{"operation", "ERA146"}}},
		{"CLEARBIT", "USER_B", 63, []oracleDiagnostic{{"sentinel", "ERA146"}}},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			for _, reduction := range []string{"NO", "YES"} {
				t.Run(fmt.Sprintf("%s/%s/%d/%s/%s", tc.command, tc.bits, tc.value, engine, reduction), func(t *testing.T) {
					lines := []oracleLine{
						{"", "@MAIN"}, {"", "#DIM USER_N"}, {"", "#DIM USER_B"}, {"", "#DIM USER_Z"},
						{"", "SKIPDISP 0"}, {"", fmt.Sprintf("USER_B=%d", tc.value)},
						{"operation", tc.command + " USER_N," + tc.bits}, {"", "USER_Z=0"},
						{"sentinel", "PRINTV 1/USER_Z"}, {"", "RETURN"},
					}
					executionOracleCheckMode(t, lines, engine, false, false, reduction, tc.want)
				})
			}
		}
	}
}

func TestOrderedNumericMethodCommandActuals(t *testing.T) {
	for _, command := range []string{"CALLF", "TRYCALLF"} {
		for _, initial := range []int{1, 2} {
			for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
				if command == "TRYCALLF" && engine == "emuera-1824" {
					continue
				}
				t.Run(fmt.Sprintf("%s/%d/%s", command, initial, engine), func(t *testing.T) {
					lines := []oracleLine{
						{"", "@MAIN"}, {"", "#DIM USER_N"}, {"", "#DIM USER_Z"}, {"", "SKIPDISP 0"},
						{"", fmt.Sprintf("USER_N=%d", initial)}, {"operation", command + " USER_F,(--USER_N)+1/USER_N"},
						{"", "USER_Z=0"}, {"sentinel", "PRINTV 1/USER_Z"}, {"", "RETURN"},
						{"", "@USER_F(ARG)"}, {"", "#FUNCTION"}, {"", "RETURNF ARG"},
					}
					site := "operation"
					if initial == 2 || command == "TRYCALLF" && engine == "common" {
						site = "sentinel"
					}
					executionOracleCheckMode(t, lines, engine, false, false, "NO", []oracleDiagnostic{{site, "ERA146"}})
				})
			}
		}
	}
}

func TestMethodCommandRejectsNonMethodBeforeActuals(t *testing.T) {
	source := "@MAIN\n#DIM USER_N\nUSER_N=1\nCALLF USER_F,(--USER_N)+1/USER_N\nRETURN\n@USER_F(ARG)\nRETURN\n"
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		t.Run(engine, func(t *testing.T) {
			result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
			if !hasDiagnostic(result, "ERA102", 4) || hasDiagnostic(result, "ERA146", 4) {
				t.Fatalf("invalid method target evaluated actuals: %+v", result.Diagnostics)
			}
		})
	}
}

func TestBitConstructionFailureStopsEvaluation(t *testing.T) {
	for _, tc := range []struct {
		name, bits, code string
	}{
		{"first bit", "64", "ERA156"},
		{"negative bit", "-1", "ERA156"},
		{"later bit", "1/USER_B,64", "ERA156"},
		{"earlier construction failure", "1/0,64", "ERA146"},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			for _, reduction := range []string{"NO", "YES"} {
				t.Run(tc.name+"/"+engine+"/"+reduction, func(t *testing.T) {
					lines := []oracleLine{
						{"", "@MAIN"}, {"", "#DIM USER_N"}, {"", "#DIM USER_B"}, {"", "#DIM USER_Z"},
						{"", "SKIPDISP 0"}, {"", "USER_B=0"}, {"operation", "SETBIT USER_N," + tc.bits},
						{"", "USER_Z=0"}, {"sentinel", "PRINTV 1/USER_Z"}, {"", "RETURN"},
					}
					executionOracleCheckMode(t, lines, engine, false, false, reduction, []oracleDiagnostic{{"operation", tc.code}})
				})
			}
		}
	}
}
