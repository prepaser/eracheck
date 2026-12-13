package integration

import (
	"fmt"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestOrderedNumericContexts(t *testing.T) {
	cases := []struct {
		name, statement, callee string
	}{
		{"for", "FOR USER_I,(--USER_N)+1/USER_N,2\nBREAK\nNEXT", ""},
		{"bit", "SETBIT USER_Q,(--USER_N)+1/USER_N", ""},
		{"bit multiple", "SETBIT USER_Q,0,(--USER_N)+1/USER_N", ""},
		{"compound", "USER_Q+=(--USER_N)+1/USER_N", ""},
		{"call", "CALL USER_FN,(--USER_N)+1/USER_N", "@USER_FN(ARG)\nRETURN\n"},
		{"optional call", "TRYCALL USER_FN,(--USER_N)+1/USER_N", "@USER_FN(ARG)\nRETURN\n"},
		{"select", "SELECTCASE (--USER_N)+1/USER_N\nCASE 1\nPRINTL value\nENDSELECT", ""},
		{"random prefix", "PRINTV RAND(2),(--USER_N)+1/USER_N", ""},
	}
	for _, tc := range cases {
		for _, initial := range []int{1, 2} {
			for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
				for _, reduction := range []string{"NO", "YES"} {
					t.Run(fmt.Sprintf("%s/%d/%s/%s", tc.name, initial, engine, reduction), func(t *testing.T) {
						lines := []oracleLine{
							{"", "@MAIN"}, {"", "#DIM USER_N"}, {"", "#DIM USER_Q"}, {"", "#DIM USER_I"}, {"", "#DIM USER_Z"},
							{"", "SKIPDISP 0"}, {"", fmt.Sprintf("USER_N=%d", initial)},
						}
						for i, line := range strings.Split(tc.statement, "\n") {
							site := ""
							if i == 0 {
								site = "operation"
							}
							lines = append(lines, oracleLine{site, line})
						}
						lines = append(lines, oracleLine{"", "USER_Z=0"}, oracleLine{"sentinel", "PRINTV 1/USER_Z"}, oracleLine{"", "RETURN"})
						if tc.callee != "" {
							for line := range strings.SplitSeq(strings.TrimSuffix(tc.callee, "\n"), "\n") {
								lines = append(lines, oracleLine{"", line})
							}
						}
						want := []oracleDiagnostic{{"operation", "ERA146"}}
						if initial == 2 {
							want = []oracleDiagnostic{{"sentinel", "ERA146"}}
						}
						executionOracleCheckMode(t, lines, engine, false, false, reduction, want)
					})
				}
			}
		}
	}
}

func TestOrderedBitTargetChangesBeforeLaterOperand(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, reduction := range []string{"NO", "YES"} {
			for _, test := range []struct {
				command, site string
			}{
				{"CLEARBIT", "operation"},
				{"SETBIT", "sentinel"},
			} {
				t.Run(engine+"/"+reduction+"/"+test.command, func(t *testing.T) {
					lines := []oracleLine{
						{"", "@MAIN"}, {"", "#DIM USER_N"}, {"", "#DIM USER_Z"}, {"", "SKIPDISP 0"},
						{"", "USER_N=1"}, {"operation", test.command + " USER_N,0,(++USER_N)+1/(USER_N-1)"},
						{"", "USER_Z=0"}, {"sentinel", "PRINTV 1/USER_Z"}, {"", "RETURN"},
					}
					executionOracleCheckMode(t, lines, engine, false, false, reduction, []oracleDiagnostic{{test.site, "ERA146"}})
				})
			}
		}
	}
}

func TestOrderedArrayAfterWrite(t *testing.T) {
	for _, initial := range []int{4, 5} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(fmt.Sprintf("%d/%s", initial, engine), func(t *testing.T) {
				source := fmt.Sprintf("@MAIN\n#DIM USER_N\n#DIM USER_A,4\n#DIM USER_Z\nSKIPDISP 0\nUSER_N=%d\nIF (--USER_N)+USER_A:USER_N\nENDIF\nUSER_Z=0\nPRINTV 1/USER_Z\nRETURN\n", initial)
				result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				var relevant int
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code == "ERA138" || diagnostic.Code == "ERA146" {
						relevant++
					}
				}
				if relevant != 1 || hasDiagnostic(result, "ERA138", 7) != (initial == 5) || hasDiagnostic(result, "ERA146", 10) != (initial == 4) {
					t.Fatalf("diagnostics = %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestOrderedBatchArrayAfterWrite(t *testing.T) {
	for _, initial := range []int{4, 5} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(fmt.Sprintf("%d/%s", initial, engine), func(t *testing.T) {
				source := fmt.Sprintf("@MAIN\n#DIM USER_N\n#DIM USER_A,4\n#DIM USER_B,4\n#DIM USER_Z\nSKIPDISP 0\nUSER_N=%d\nUSER_B:0=--USER_N,USER_A:USER_N\nUSER_Z=0\nPRINTV 1/USER_Z\nRETURN\n", initial)
				result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				var relevant int
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code == "ERA138" || diagnostic.Code == "ERA146" {
						relevant++
					}
				}
				if relevant != 1 || hasDiagnostic(result, "ERA138", 8) != (initial == 5) || hasDiagnostic(result, "ERA146", 10) != (initial == 4) {
					t.Fatalf("diagnostics = %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestOrderedArrayPrefixAfterWrite(t *testing.T) {
	for _, tc := range []struct {
		name, array    string
		index, divisor int
		code, site     string
	}{
		{"in bounds", "USER_A:USER_I", 4, 1, "ERA146", "operation"},
		{"out of bounds", "USER_A:USER_I", 5, 1, "ERA138", "operation"},
		{"completes", "USER_A:USER_I", 4, 2, "ERA146", "sentinel"},
		{"composed in bounds", "(USER_A:USER_I)+1", 4, 1, "ERA146", "operation"},
		{"random after write", "RAND(2)", 4, 1, "ERA146", "operation"},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(tc.name+"/"+engine, func(t *testing.T) {
				lines := []oracleLine{
					{"", "@MAIN"}, {"", "#DIM USER_N"}, {"", "#DIM USER_I"}, {"", "#DIM USER_A,4"}, {"", "#DIM USER_Z"},
					{"", "SKIPDISP 0"}, {"", fmt.Sprintf("USER_N=%d", tc.divisor)}, {"", fmt.Sprintf("USER_I=%d", tc.index)},
					{"operation", "PRINTV --USER_I," + tc.array + ",(--USER_N)+1/USER_N"},
					{"", "USER_Z=0"}, {"sentinel", "PRINTV 1/USER_Z"}, {"", "RETURN"},
				}
				executionOracleCheck(t, lines, engine, false, false, []oracleDiagnostic{{tc.site, tc.code}})
			})
		}
	}
}

func TestOrderedUnknownArrayEvaluation(t *testing.T) {
	for _, tc := range []struct {
		name, expression, site string
	}{
		{"eager", "USER_A:USER_I+((--USER_N)+1/USER_N)", "operation"},
		{"short circuit", "USER_A:USER_I&&((--USER_N)+1/USER_N)", "sentinel"},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(tc.name+"/"+engine, func(t *testing.T) {
				lines := []oracleLine{
					{"", "@MAIN"}, {"", "#DIM USER_N"}, {"", "#DIM USER_I"}, {"", "#DIM USER_A,4"}, {"", "#DIM USER_Z"},
					{"", "SKIPDISP 0"}, {"", "USER_N=1"}, {"", "USER_I=0"},
					{"operation", "PRINTV " + tc.expression}, {"", "USER_Z=0"}, {"sentinel", "PRINTV 1/USER_Z"}, {"", "RETURN"},
				}
				executionOracleCheck(t, lines, engine, false, false, []oracleDiagnostic{{tc.site, "ERA146"}})
			})
		}
	}
}
