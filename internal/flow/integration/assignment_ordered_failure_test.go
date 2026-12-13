package integration

import (
	"fmt"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestAssignmentOrderedNumericFailure(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, test := range []struct {
			name, setup, assignment, code string
			tail                          bool
		}{
			{"compound domain", "USER_N=0", "USER_A:USER_I/=(--USER_N)+SQRT(USER_N)", "ERA178", false},
			{"compound overflow", "USER_N=-9223372036854775807", "USER_A:USER_I/=(--USER_N)/-1", "ERA156", false},
			{"compound zero", "USER_N=1", "USER_A:USER_I/=(--USER_N)+1/USER_N", "ERA146", false},
			{"selector domain", "USER_N=0", "USER_A:(SQRT(--USER_N))/=1", "ERA178", false},
			{"selector overflow", "USER_N=-9223372036854775807", "USER_A:((--USER_N)/-1)/=1", "ERA156", false},
			{"selector domain skipped", "USER_N=0", "USER_A:(SQRT(--USER_N))/=0", "ERA146", false},
			{"batch domain", "USER_N=0\nUSER_I=4", "USER_A:USER_I=(--USER_N)+SQRT(USER_N),1", "ERA178", false},
			{"batch overflow", "USER_N=-9223372036854775807", "USER_A:USER_I=(--USER_N)/-1,1", "ERA156", false},
			{"batch zero", "USER_N=1\nUSER_I=4", "USER_A:USER_I=(--USER_N)+1/USER_N,1", "ERA146", false},
			{"batch prior write", "USER_N=1", "USER_A:USER_I=--USER_N,1/USER_N", "ERA146", false},
			{"batch succeeds", "USER_N=2", "USER_A:USER_I=(--USER_N)+SQRT(USER_N),1", "", true},
			{"compound succeeds", "USER_N=2", "USER_A:USER_I/=(--USER_N)+SQRT(USER_N)", "", true},
		} {
			t.Run(fmt.Sprintf("%s/%s", engine, test.name), func(t *testing.T) {
				prefix := "@MAIN\n#DIM USER_A,4\n#DIM USER_I\n#DIM USER_N\n#DIM USER_T\nSKIPDISP 0\nUSER_I=1\n" + test.setup + "\n"
				line := 1 + strings.Count(prefix, "\n")
				source := prefix + test.assignment + "\nUSER_T=0\nPRINTV 1/USER_T\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				for _, code := range []string{"ERA138", "ERA146", "ERA156", "ERA178"} {
					if got, want := hasDiagnostic(result, code, line), code == test.code; got != want {
						t.Fatalf("%s at assignment = %t, want %t: %+v", code, got, want, result.Diagnostics)
					}
				}
				if got := hasDiagnostic(result, "ERA146", line+2); got != test.tail {
					t.Fatalf("tail = %t, want %t: %+v", got, test.tail, result.Diagnostics)
				}
			})
		}
	}
}

func TestBatchAssignmentPreservesOperandWritesAndInvalidatesElements(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		t.Run(engine, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_A,4\n#DIM USER_I\n#DIM USER_N\nSKIPDISP 0\n" +
				"USER_I=1\nUSER_N=1\nUSER_A:2=0\nUSER_A:USER_I=(--USER_N)+1,2\n" +
				"PRINTV 1/USER_A:2\nPRINTV 1/USER_N\nRETURN\n"
			result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
			if hasDiagnostic(result, "ERA146", 10) || !hasDiagnostic(result, "ERA146", 11) {
				t.Fatalf("incorrect post-assignment state: %+v", result.Diagnostics)
			}
		})
	}
}

func TestCompoundAssignmentAllOutcomesStop(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, test := range []struct {
			name, index, divisor, want string
			tail                       bool
		}{
			{"zero or bounds", "4", "RAND(2)", "", false},
			{"nonzero bounds", "4", "RAND(2)+1", "ERA138", false},
			{"in-bounds may complete", "0", "RAND(2)", "", true},
		} {
			t.Run(fmt.Sprintf("%s/%s", engine, test.name), func(t *testing.T) {
				source := "@MAIN\n#DIM USER_A,4\n#DIM USER_I\n#DIM USER_T\nSKIPDISP 0\n" +
					"USER_I=" + test.index + "\nUSER_A:USER_I/=" + test.divisor + "\nUSER_T=0\nPRINTV 1/USER_T\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if got := hasDiagnostic(result, "ERA138", 7); got != (test.want == "ERA138") {
					t.Fatalf("bounds diagnostic = %t, want %s: %+v", got, test.want, result.Diagnostics)
				}
				if got := hasDiagnostic(result, "ERA146", 9); got != test.tail {
					t.Fatalf("tail = %t, want %t: %+v", got, test.tail, result.Diagnostics)
				}
			})
		}
	}
}

func TestCompoundAssignmentReevaluatesSelectorAfterDivision(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, operator := range []string{"/=", "%="} {
			for _, test := range []struct {
				name, index, value, divisor, want string
				tail                              bool
			}{
				{"write bounds", "2", "1", "-1", "ERA138", false},
				{"overflow before write", "2", "-9223372036854775807-1", "-1", "ERA156", false},
				{"different divisor", "2", "1", "-2", "ERA138", false},
				{"in range", "1", "1", "-1", "", true},
			} {
				t.Run(fmt.Sprintf("%s/%s/%s", engine, operator, test.name), func(t *testing.T) {
					source := "@MAIN\n#DIM USER_A,4\n#DIM USER_I\n#DIM USER_T\nSKIPDISP 0\n" +
						"USER_I=" + test.index + "\nUSER_A:3=" + test.value + "\nUSER_A:(++USER_I)" + operator + test.divisor + "\nUSER_T=0\nPRINTV 1/USER_T\nRETURN\n"
					result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
					for _, code := range []string{"ERA138", "ERA156"} {
						if got, want := hasDiagnostic(result, code, 8), code == test.want; got != want {
							t.Fatalf("%s at assignment = %t, want %t: %+v", code, got, want, result.Diagnostics)
						}
					}
					if got := hasDiagnostic(result, "ERA146", 10); got != test.tail {
						t.Fatalf("tail = %t, want %t: %+v", got, test.tail, result.Diagnostics)
					}
				})
			}
		}
	}
}

func TestBatchUnknownMutationDoesNotKeepOldValue(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		t.Run(engine, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_A,4\n#DIM USER_I\n#DIM USER_N\nSKIPDISP 0\n" +
				"USER_I=0\nUSER_N=1\nUSER_A:USER_I=(--USER_N)+RAND(2),2\nPRINTV 1/(USER_N-1)\nRETURN\n"
			result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
			if hasDiagnostic(result, "ERA146", 9) {
				t.Fatalf("stale pre-assignment value caused a false diagnostic: %+v", result.Diagnostics)
			}
		})
	}
}
