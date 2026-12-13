package analysis

import (
	"strings"
	"testing"
)

func TestImplicitLocalInitialValuesAreStatic(t *testing.T) {
	result := analyzeInitialValueFiles(t, map[string]string{
		"main.erb": "@F(ARG=GETNUM(ITEMPRICE, \"KEY\", USER_DIM))\n#DIM USER_DIM = 0\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	if hasInitialValueCandidate(result, "ERA176", 1) {
		t.Fatalf("implicit static local was treated as dynamic: %#v", result.Candidates)
	}
}

func TestImplicitLocalArrayTailIsKnownZero(t *testing.T) {
	result := analyzeInitialValueFiles(t, map[string]string{
		"main.erb": "@F(ARG=GETNUM(ITEMPRICE, \"KEY\", USER_ARRAY:1))\n#DIM USER_ARRAY, 2 = 1\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	if hasInitialValueCandidate(result, "ERA176", 1) {
		t.Fatalf("implicit local array tail was treated as unknown: %#v", result.Candidates)
	}
}

func TestHeaderDefaultsEvaluateLeftToRight(t *testing.T) {
	for _, test := range []struct {
		first string
		fault bool
	}{{"++USER_DIM", false}, {"0", true}} {
		t.Run(test.first, func(t *testing.T) {
			result := analyzeCleanInitialValueFiles(t, map[string]string{
				"global.erh": "#DIM USER_DIM = 0\n",
				"main.erb":   "@F(ARG:0=GETNUM(ITEMPRICE, \"KEY\", " + test.first + "), ARG:1=GETNUM(ITEMPRICE, \"KEY\", 1 / USER_DIM))\n#FUNCTION\nRETURNF ARG:1\n@MAIN\nRETURN\n",
			})
			faults := 0
			for _, candidate := range result.Candidates {
				if candidate.Code == "ERA176" && candidate.At.Line == 1 && strings.Contains(candidate.Message, "division or remainder by zero") {
					faults++
				} else {
					t.Fatalf("unexpected header diagnostic: %#v", result.Candidates)
				}
			}
			want := 0
			if test.fault {
				want = 1
			}
			if faults != want {
				t.Fatalf("division faults = %d, want %d: %#v", faults, want, result.Candidates)
			}
		})
	}
}

func TestLocalStringConstantsDoNotLeakAcrossFunctions(t *testing.T) {
	result := analyzeCleanInitialValueFiles(t, map[string]string{
		"global.erh": "#DIM USER_ITEMS, 2\n",
		"main.erb":   "@F(ARG=VARSIZE(TEXT_A))\n#DIMS CONST TEXT_A = \"USER_ITEMS\"\n#FUNCTION\nRETURNF ARG\n@G(ARG=VARSIZE(TEXT_A))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	if len(result.Candidates) != 1 || result.Candidates[0].Code != "ERA176" || result.Candidates[0].At.Line != 5 || !strings.Contains(result.Candidates[0].Message, "not a compile-time term") {
		t.Fatalf("local string constant leaked into another function: %#v", result.Candidates)
	}
}

func TestLocalStringConstantCanUseLocalNumericConst(t *testing.T) {
	result := analyzeInitialValueFiles(t, map[string]string{
		"main.erb": "@F(ARG=VARSIZE(TEXT_A))\n#DIM CONST USER_N = 1\n#DIMS CONST TEXT_A = TOSTR(USER_N)\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	if !hasInitialValueCandidate(result, "ERA176", 1) {
		t.Fatalf("local string constant did not use the local numeric constant: %#v", result.Candidates)
	}
}

func TestStringExpressionTypeIncludesCompoundConstants(t *testing.T) {
	result := analyzeInitialValueFiles(t, map[string]string{
		"global.erh": "#DIMS CONST USER_TEXT = \"text\"\n",
		"main.erb":   "@F(ARG=USER_TEXT + \"suffix\")\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	if !hasInitialValueCandidate(result, "ERA176", 1) {
		t.Fatalf("compound string constant was accepted as numeric: %#v", result.Candidates)
	}
}

func TestConstantCyclesAndPseudoDimensionsAreRejected(t *testing.T) {
	result := analyzeInitialValueFiles(t, map[string]string{
		"global.erh": "#DIM CONST USER_A = USER_B\n#DIM CONST USER_B = USER_A\n#DIM USER_TOO_LARGE, __INT_MAX__\n",
	})
	if !hasInitialValueCandidate(result, "ERA170", 1) || !hasInitialValueCandidate(result, "ERA170", 2) {
		t.Fatalf("constant cycle was accepted: %#v", result.Candidates)
	}
	if !hasInitialValueCandidate(result, "ERA170", 3) && !hasInitialValueCandidate(result, "ERA151", 3) {
		t.Fatalf("pseudo-extreme dimension was accepted: %#v", result.Candidates)
	}
}
