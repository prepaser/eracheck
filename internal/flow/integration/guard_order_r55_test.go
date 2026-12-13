package integration

import (
	"strconv"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestGuardedArgumentOrderWithMutation(t *testing.T) {
	cases := []struct {
		name, source, expected string
		blocked                string
	}{
		{"rgb second", "#DIM USER_X\nUSER_X=254\nPRINTV COLOR_FROMRGB(++USER_X,USER_X+1,256)\n", "argument 2", "argument 3"},
		{"rgb third", "#DIM USER_X\nUSER_X=253\nPRINTV COLOR_FROMRGB(++USER_X,USER_X+1,256)\n", "argument 3", "argument 2"},
		{"rgb increments", "#DIM USER_X\nUSER_X=254\nPRINTV COLOR_FROMRGB(++USER_X,++USER_X,256)\n", "argument 2", "argument 3"},
		{"previous print mutation", "#DIM USER_X\nUSER_X=1\nPRINTV ++USER_X,GETBIT(USER_X,64)\n", "GETBIT", ""},
		{"mutating selector", "#DIMS USER_A,3\n#DIM USER_X\nUSER_X=0\nPRINTV FINDELEMENT(USER_A:(++USER_X),\"(\",0,3)\n", "regular expression", ""},
	}
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, tc := range cases {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				result := analyzeSource(t, "@MAIN\n"+tc.source+"RETURN\n", model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				found := false
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code != "ERA178" {
						continue
					}
					found = found || strings.Contains(diagnostic.Message, tc.expected)
					if tc.blocked != "" && strings.Contains(diagnostic.Message, tc.blocked) {
						t.Fatalf("unexpected later error: %+v", result.Diagnostics)
					}
				}
				if !found {
					t.Fatalf("missing error %q: %+v", tc.expected, result.Diagnostics)
				}
			})
		}
	}
}

func TestArrayRangeWaitsForSelector(t *testing.T) {
	methods := []struct {
		name, declaration, value string
	}{
		{"MAXARRAY", "#DIM USER_A,3", ""},
		{"MINARRAY", "#DIM USER_A,3", ""},
		{"SUMARRAY", "#DIM USER_A,3", ""},
		{"MATCH", "#DIM USER_A,3", "0,"},
		{"INRANGEARRAY", "#DIM USER_A,3", "0,1,"},
		{"STRJOIN", "#DIMS USER_A,3", "\",\","},
	}
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, method := range methods {
			for _, divisor := range []int{0, 1} {
				t.Run(engine+"/"+method.name+strconv.Itoa(divisor), func(t *testing.T) {
					print := "PRINTV "
					if method.name == "STRJOIN" {
						print = "PRINTS "
					}
					source := "@MAIN\n" + method.declaration + "\n#DIM USER_Z\nUSER_Z=" + strconv.Itoa(divisor) + "\n" + print + method.name + "(USER_A:(1/USER_Z)," + method.value + "-1,3)\nRETURN\n"
					result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
					division, rangeFailure := false, false
					for _, diagnostic := range result.Diagnostics {
						division = division || diagnostic.Code == "ERA146"
						rangeFailure = rangeFailure || diagnostic.Code == "ERA178" && strings.Contains(diagnostic.Message, "cannot be negative")
					}
					if division != (divisor == 0) || rangeFailure != (divisor == 1) {
						t.Fatalf("division=%v range=%v: %+v", division, rangeFailure, result.Diagnostics)
					}
				})
			}
		}
	}
}

func TestGuardedArgumentUnknownMutationKeepsBothPaths(t *testing.T) {
	source := "@MAIN\n#DIM USER_X\nUSER_X=0\nPRINTV (RAND:2 ? ++USER_X # 0),GETBIT(1/USER_X,64)\nRETURN\n"
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		t.Run(engine, func(t *testing.T) {
			result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA178" && strings.Contains(diagnostic.Message, "GETBIT") && engine != "emuera-1824" {
					t.Fatalf("path-dependent check was reported: %+v", result.Diagnostics)
				}
			}
		})
	}
}

func TestSumArraySelectorUsesEachDimension(t *testing.T) {
	cases := []struct {
		selector, expected, blocked string
	}{
		{"(1/USER_Z):0", "ERA146", "ERA178"},
		{"4:0", "ERA138", "ERA178"},
		{"1:0", "ERA178", "ERA146"},
	}
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, tc := range cases {
			t.Run(engine+"/"+tc.selector, func(t *testing.T) {
				source := "@MAIN\n#DIM USER_A,2,5\n#DIM USER_Z\nUSER_Z=0\nPRINTV SUMARRAY(USER_A:" + tc.selector + ",-1,5)\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if !hasDiagnostic(result, tc.expected, 5) || hasDiagnostic(result, tc.blocked, 5) {
					t.Fatalf("expected %s without %s: %+v", tc.expected, tc.blocked, result.Diagnostics)
				}
			})
		}
	}
}

func TestArrayRangeWaitsForLiteralSelectorConstruction(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, method := range []string{"MAXARRAY", "MINARRAY", "SUMARRAY"} {
			t.Run(engine+"/"+method, func(t *testing.T) {
				source := "@MAIN\n#DIM USER_A,3\nPRINTV " + method + "(USER_A:999,-1,3)\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if !hasDiagnostic(result, "ERA138", 3) || hasDiagnostic(result, "ERA178", 3) {
					t.Fatalf("selector construction must fail first: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestArrayRangeSelectorAfterMutatingRangeOperand(t *testing.T) {
	source := "@MAIN\n#DIM USER_A,3\n#DIM USER_Z\nUSER_Z=1\nPRINTV MAXARRAY(USER_A:(1/USER_Z),--USER_Z,-1)\nRETURN\n"
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		t.Run(engine, func(t *testing.T) {
			result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
			if hasDiagnostic(result, "ERA178", 5) {
				t.Fatalf("range check followed a failing selector: %+v", result.Diagnostics)
			}
		})
	}
}
