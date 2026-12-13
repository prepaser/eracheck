package integration

import (
	"fmt"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestConcreteOracleRejectsReachableERA200(t *testing.T) {
	operators := []string{"<", "<=", "==", "!=", ">", ">="}
	for value := -2; value <= 2; value++ {
		for bound := -2; bound <= 2; bound++ {
			assertConcreteComparisonsReachable(t, value, bound, operators)
		}
	}
}

func assertConcreteComparisonsReachable(t *testing.T, value, bound int, operators []string) {
	t.Helper()
	for _, operator := range operators {
		source := fmt.Sprintf("@MAIN\n#DIM USER_X\nUSER_X = %d\nIF USER_X %s %d\nPRINTL body\nENDIF\n", value, operator, bound)
		result := analyzeSource(t, source, model.Config{})
		assertNoUnexpectedErrors(t, result)
		concrete := 0
		switch operator {
		case "<":
			if value < bound {
				concrete = 1
			}
		case "<=":
			if value <= bound {
				concrete = 1
			}
		case "==":
			if value == bound {
				concrete = 1
			}
		case "!=":
			if value != bound {
				concrete = 1
			}
		case ">":
			if value > bound {
				concrete = 1
			}
		case ">=":
			if value >= bound {
				concrete = 1
			}
		}
		for _, diagnostic := range result.Diagnostics {
			if diagnostic.Code == "ERA200" && diagnostic.Line == 5 && concrete != 0 {
				t.Fatalf("reachable body diagnosed for %d %s %d: %#v", value, operator, bound, diagnostic)
			}
		}
	}
}

func TestConcreteOracleKeepsUnknownEffectsSilent(t *testing.T) {
	result := analyzeSource(t, `@MAIN
#DIM USER_X
#DIM USER_A, 2
#DIMS USER_NAME
USER_NAME '= "MUTATE_" + TOSTR(RAND:2)
CALLFORM %USER_NAME%, USER_X
PRINTV 1 / USER_X
PRINTV USER_A:USER_X
PRINTV MAP_EXIST(USER_NAME)
RETURN
@MUTATE_0(USER_REF)
#DIM REF USER_REF
USER_REF = 1
RETURN
@MUTATE_1(USER_REF)
#DIM REF USER_REF
USER_REF = 0
RETURN
`, model.Config{})
	assertNoUnexpectedErrors(t, result)
	for _, diagnostic := range result.Diagnostics {
		switch diagnostic.Code {
		case "ERA138", "ERA146", "ERA156", "ERA178", "ERA200":
			t.Fatalf("unknown state produced %s: %#v", diagnostic.Code, result.Diagnostics)
		}
	}
}
func TestConcreteOracleKeepsUnknownAliasesAndRecursionSilent(t *testing.T) {
	fixtures := []string{
		`@MAIN
#DIM USER_X
#DIM USER_A, 2
USER_X = RAND:2
CALL MUTATE(USER_A)
PRINTV 1 / USER_A:USER_X
RETURN
@MUTATE(USER_REF)
#DIM REF USER_REF,0
USER_REF:0 = 1
RETURN
`,
		`@MAIN
#DIM USER_X
USER_X = RAND:2
USER_X = LOOP(USER_X)
PRINTV 1 / USER_X
RETURN
@LOOP(ARG)
#FUNCTION
SIF ARG
RETURNF LOOP(ARG - 1)
RETURNF ARG
`,
	}
	for _, source := range fixtures {
		result := analyzeSource(t, source, model.Config{})
		assertNoUnexpectedErrors(t, result)
		for _, diagnostic := range result.Diagnostics {
			switch diagnostic.Code {
			case "ERA138", "ERA146", "ERA156", "ERA178", "ERA200":
				t.Fatalf("unknown alias/recursion produced %s: %#v",
					diagnostic.Code, result.Diagnostics)
			}
		}
	}
}
func TestConcreteOracleLoopReachability(t *testing.T) {
	for start := -1; start <= 2; start++ {
		for end := -1; end <= 2; end++ {
			assertConcreteLoopReachability(t, start, end)
		}
	}
}

func assertConcreteLoopReachability(t *testing.T, start, end int) {
	t.Helper()
	source := fmt.Sprintf("@MAIN\n#DIM USER_I\nFOR USER_I, %d, %d\nPRINTV USER_I\nNEXT\nPRINTL done\n", start, end)
	result := analyzeSource(t, source, model.Config{})
	assertNoUnexpectedErrors(t, result)
	iterations := max(0, end-start)
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" && diagnostic.Line == 4 && iterations > 0 {
			t.Fatalf("reachable loop body diagnosed for %d..%d: %#v", start, end, diagnostic)
		}
		if diagnostic.Code == "ERA200" && diagnostic.Line == 6 {
			t.Fatalf("loop exit diagnosed for %d..%d: %#v", start, end, diagnostic)
		}
	}
}
