package analysis

import (
	"strings"
	"testing"
)

func TestFormalIndexRestructuringPrecedesDefaults(t *testing.T) {
	for _, test := range []struct {
		name, effect, divisor string
		fault                 bool
	}{
		{"increment", "++USER_X", "USER_X", false},
		{"no mutation", "0", "USER_X", true},
		{"increment reaches zero", "++USER_X", "USER_X-1", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := analyzeCleanInitialValueFiles(t, map[string]string{
				"global.erh": "#DIM USER_X = 0\n",
				"main.erb":   "@F(ARG:(1+GETNUM(ITEMPRICE,\"\"," + test.effect + ")),ARG:1=GETNUM(ITEMPRICE,\"\",1/(" + test.divisor + ")))\nRETURN\n@MAIN\nRETURN\n",
			})
			var fault bool
			for _, diagnostic := range result.Candidates {
				if diagnostic.Code != "ERA176" {
					continue
				}
				if strings.Contains(diagnostic.Message, "subscript must be a compile-time constant") {
					t.Fatalf("metadata call incorrectly rejected: %#v", result.Candidates)
				}
				if strings.Contains(diagnostic.Message, "division or remainder by zero") {
					fault = true
				}
			}
			if fault != test.fault {
				t.Fatalf("division fault=%t, want %t: %#v", fault, test.fault, result.Candidates)
			}
		})
	}
}

func TestExpressionConstructionRejectsConstIncrement(t *testing.T) {
	result := analyzeCleanInitialValueFiles(t, map[string]string{
		"global.erh": "#DIM CONST USER_C = 0\n#DIM USER_M = 0\n",
		"main.erb":   "@F(ARG:0=++USER_C,ARG:1=USER_C--)\n#DIM USER_D = --USER_C\n#DIMS USER_S\nPRINTV USER_C++\nPRINTV ++USER_M\nUSER_S = TOSTR(++USER_C)\nUSER_S '= TOSTR(++USER_C)\nRETURN\n@MAIN\nRETURN\n",
	})
	for line, code := range map[int]string{1: "ERA176", 2: "ERA170", 4: "ERA156", 7: "ERA156"} {
		if !hasInitialValueCandidate(result, code, line) {
			t.Errorf("missing CONST increment on line %d: %#v", line, result.Candidates)
		}
	}
	for _, line := range []int{5, 6} {
		if hasInitialValueCandidate(result, "ERA156", line) {
			t.Errorf("non-executed or mutable increment rejected on line %d: %#v", line, result.Candidates)
		}
	}
}

func TestAssignmentRejectsAdjacentUnaryOnlyInEvaluatedSource(t *testing.T) {
	result := analyzeCleanInitialValueFiles(t, map[string]string{
		"main.erb": "@MAIN\n#DIM USER_X\n#DIMS USER_S\nUSER_X = -+1\nUSER_X = -(+1)\nUSER_S = -+1\nUSER_S '= TOSTR(-+1)\nPRINTS TOSTR(-+1)\nPRINTS TOSTR(-(+1))\nPRINTS @\"{-+USER_X}\"\nPRINTS @\"{-(+USER_X)}\"\nRETURN\n",
	})
	for _, line := range []int{4, 7, 8, 10} {
		if !hasInitialValueCandidate(result, "ERA159", line) {
			t.Errorf("missing unary syntax error on line %d: %#v", line, result.Candidates)
		}
	}
	for _, line := range []int{5, 6, 9, 11} {
		if hasInitialValueCandidate(result, "ERA159", line) {
			t.Errorf("valid source rejected on line %d: %#v", line, result.Candidates)
		}
	}
}

func TestUncertainFormalIndexEffectsDoNotCreateExactState(t *testing.T) {
	for _, test := range []struct {
		name, index, divisor string
	}{
		{"repeated unary", `-GETNUM(ITEMPRICE,"",++USER_X)`, "USER_X-2"},
		{"dynamic key", `GETNUM(ITEMPRICE,USER_KEY,++USER_X)`, "USER_X-1"},
		{"conditional restructure", `0 && GETNUM(ITEMPRICE,"",++USER_X)`, "USER_X"},
		{"user call", `GETNUM(ITEMPRICE,"",MUTF())`, "USER_X"},
		{"unknown nested array", `USER_MISSING:(GETNUM(ITEMPRICE,"",++USER_X))`, "USER_X-1"},
		{"unknown reference selector", `GETNUM(USER_MISSING:0,"",++USER_X)`, "USER_X-1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := analyzeInitialValueFiles(t, map[string]string{
				"global.erh": "#DIM USER_X = 0\n#DIMS USER_KEY = \"KEY\"\n",
				"main.erb":   "@F(ARG:(" + test.index + "),ARG:1=GETNUM(ITEMPRICE,\"\",1/(" + test.divisor + ")))\nRETURN\n@MUTF\n#FUNCTION\nUSER_X = 1\nRETURNF 1\n@MAIN\nRETURN\n",
			})
			for _, diagnostic := range result.Candidates {
				if diagnostic.Code == "ERA176" && strings.Contains(diagnostic.Message, "division or remainder by zero") {
					t.Fatalf("uncertain index effects created a false zero: %#v", result.Candidates)
				}
			}
		})
	}
}

func TestOpaqueFormalEffectsRespectUnsortedSourceOrder(t *testing.T) {
	result := analyzeInitialValueFiles(t, map[string]string{
		"global.erh": "#DIM USER_X = 0\n",
		"a.erb":      "@CHECK(ARG=GETNUM(ITEMPRICE,\"\",1/USER_X))\nRETURN\n",
		"z.erb":      "@F(ARG:(GETNUM(ITEMPRICE,\"\",MUTF())))\nRETURN\n@MUTF\n#FUNCTION\nUSER_X = 1\nRETURNF 1\n@MAIN\nRETURN\n",
	})
	for _, diagnostic := range result.Candidates {
		if diagnostic.Code == "ERA176" && strings.Contains(diagnostic.Message, "division or remainder by zero") {
			t.Fatalf("unsorted formal effects retained an exact zero: %#v", result.Candidates)
		}
	}
}

func TestPureFormalIndexDoesNotWidenLoaderState(t *testing.T) {
	result := analyzeInitialValueFiles(t, map[string]string{
		"global.erh": "#DIM USER_X = 0\n",
		"main.erb":   "@F(ARG:(ABS(0)),ARG:1=GETNUM(ITEMPRICE,\"\",1/USER_X))\nRETURN\n@MAIN\nRETURN\n",
	})
	if !hasInitialValueCandidate(result, "ERA176", 1) {
		t.Fatalf("pure formal index lost the known zero: %#v", result.Candidates)
	}
}

func TestConstIncrementsInUnselectedFormattedBranches(t *testing.T) {
	result := analyzeCleanInitialValueFiles(t, map[string]string{
		"global.erh": "#DIM CONST USER_C = 0\n#DIM USER_M = 0\n",
		"main.erb": `@MAIN
#DIMS USER_S
PRINTS @"\@0?{++USER_C}#ok\@"
PRINTS @"\@0?{++USER_M}#ok\@"
USER_S = \@0?{++USER_C}#ok\@
PRINTL \@0?{++USER_C}#ok\@
RETURN
`,
	})
	for _, line := range []int{3, 5} {
		if !hasInitialValueCandidate(result, "ERA156", line) {
			t.Errorf("missing CONST increment on line %d: %#v", line, result.Candidates)
		}
	}
	for _, line := range []int{4, 6} {
		if hasInitialValueCandidate(result, "ERA156", line) {
			t.Errorf("mutable or raw text was rejected on line %d: %#v", line, result.Candidates)
		}
	}
}

func TestFormalMetadataIndexReportsItsRuntimeArithmeticFault(t *testing.T) {
	for _, test := range []struct {
		name, index string
		fault       bool
	}{
		{"direct", `GETNUM(ITEMPRICE,"",1/0)`, true},
		{"nested", `1+GETNUM(ITEMPRICE,"",1/0)`, true},
		{"dynamic key", `GETNUM(ITEMPRICE,USER_KEY,1/0)`, false},
		{"unknown reference", `GETNUM(USER_MISSING,"",1/0)`, false},
		{"unproven pseudo-variable", `GETNUM(RAND,"",1/0)`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := analyzeInitialValueFiles(t, map[string]string{
				"emuera.config": "Reduce argument on load:NO\n",
				"global.erh":    "#DIMS USER_KEY = \"KEY\"\n",
				"main.erb":      "@F(ARG:(" + test.index + "))\nRETURN\n@MAIN\nRETURN\n",
			})
			fault := false
			for _, candidate := range result.Candidates {
				if candidate.Code == "ERA176" && strings.Contains(candidate.Message, "division or remainder by zero") {
					fault = true
				}
			}
			if fault != test.fault {
				t.Fatalf("metadata division fault=%t, want %t: %#v", fault, test.fault, result.Candidates)
			}
		})
	}
}

func TestConstIncrementInHeaderPreventsLaterDefaultEvaluation(t *testing.T) {
	result := analyzeCleanInitialValueFiles(t, map[string]string{
		"global.erh": "#DIM CONST USER_C = 0\n#DIM USER_X = 0\n",
		"main.erb":   "@F(ARG:0=++USER_C,ARG:1=GETNUM(ITEMPRICE,\"\",1/USER_X))\nRETURN\n@MAIN\nRETURN\n",
	})
	var invalid bool
	for _, diagnostic := range result.Candidates {
		if diagnostic.Code == "ERA176" && strings.Contains(diagnostic.Message, "CONST") {
			invalid = true
		}
		if diagnostic.Code == "ERA176" && strings.Contains(diagnostic.Message, "division or remainder by zero") {
			t.Fatalf("unreached default reported: %#v", result.Candidates)
		}
	}
	if !invalid {
		t.Fatalf("missing CONST increment diagnostic: %#v", result.Candidates)
	}
}

func TestInvalidUnaryInHeaderPreventsLaterDefaultEvaluation(t *testing.T) {
	result := analyzeInitialValueFiles(t, map[string]string{
		"global.erh": "#DIM USER_X = 0\n",
		"main.erb":   "@F(ARG:0=-+USER_X,ARG:1=GETNUM(ITEMPRICE,\"\",1/USER_X))\nRETURN\n@MAIN\nRETURN\n",
	})
	var invalid bool
	for _, diagnostic := range result.Candidates {
		if diagnostic.Code == "ERA176" && strings.Contains(diagnostic.Message, "consecutive unary") {
			invalid = true
		}
		if diagnostic.Code == "ERA176" && strings.Contains(diagnostic.Message, "division or remainder by zero") {
			t.Fatalf("unreached default reported: %#v", result.Candidates)
		}
	}
	if !invalid {
		t.Fatalf("missing unary syntax diagnostic: %#v", result.Candidates)
	}
}

func TestFormalIndexMetadataArgumentsFollowPriorEffects(t *testing.T) {
	result := analyzeCleanInitialValueFiles(t, map[string]string{
		"global.erh": "#DIM USER_X = 0\n",
		"main.erb":   "@F(ARG:(2+GETNUM(ITEMPRICE,\"\",++USER_X)+GETNUM(ITEMPRICE,\"\",1/USER_X)),ARG:1=GETNUM(ITEMPRICE,\"\",1/(USER_X-1)))\nRETURN\n@MAIN\nRETURN\n",
	})
	faults := 0
	for _, diagnostic := range result.Candidates {
		if diagnostic.Code == "ERA176" && strings.Contains(diagnostic.Message, "division or remainder by zero") {
			faults++
			if !strings.Contains(diagnostic.Message, "default value for argument 2") {
				t.Errorf("formal index used a stale divisor: %#v", result.Candidates)
			}
		}
	}
	if faults != 1 {
		t.Fatalf("faults=%d, want only the later default fault: %#v", faults, result.Candidates)
	}
}

func TestFormalMetadataReferenceIdentityNeedNotBeConstant(t *testing.T) {
	result := analyzeCleanInitialValueFiles(t, map[string]string{
		"global.erh": "#DIM USER_ARRAY, 3\n",
		"main.erb":   "@F(ARG:(1+GETNUM(USER_ARRAY,\"\")))\nRETURN\n@MAIN\nRETURN\n",
	})
	if hasInitialValueCandidate(result, "ERA176", 1) {
		t.Fatalf("mutable reference identity was mistaken for a nonconstant value: %#v", result.Candidates)
	}
}
