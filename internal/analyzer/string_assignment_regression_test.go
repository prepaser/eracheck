package analyzer

import (
	"slices"
	"testing"
)

func TestAssignmentFullWidthSpaceFollowsResolvedValueType(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, level := range []string{"light", "full"} {
			t.Run(engine+"/"+level, func(t *testing.T) {
				result := analyzeFixture(t, map[string]string{
					"emuera.config": "Whitespace includes full-width space:NO\nSystemAllowFullSpace:NO\n",
					facadeTestFile: "\ufeff" + `@MAIN
#DIM USER_N
#DIMS USER_TEXT
USER_N = 1　+ 2
FLAG = 1　+ 2
USER_N = STRLENS("a%　b%")
USER_TEXT = literal　
USER_TEXT = %TOSTR(1　+ 2)%
LOCALS = literal　
PRINTFORM text　= {1}
RETURN
`,
				}, Options{Engine: engine, AnalysisLevel: level})
				var lines []int
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code == "ERA159" {
						lines = append(lines, diagnostic.Line)
					}
				}
				if !slices.Equal(lines, []int{4, 5, 8}) {
					t.Fatalf("assignment syntax lines = %v: %+v", lines, result.Diagnostics)
				}
			})
		}
	}
}

func TestStringAssignmentChecksTargetAndAllValues(t *testing.T) {
	for _, assignment := range []string{
		`USER_S:(1/0) '= "ok"`,
		`USER_S:0 '= TOSTR(1/0), "ok"`,
		`USER_S:0 '= "ok", TOSTR(1/0)`,
	} {
		t.Run(assignment, func(t *testing.T) {
			result := analyzeFixture(t, map[string]string{facadeTestFile: "@MAIN\n#DIMS USER_S,2\n" + assignment + "\nRETURN\n"}, Options{Engine: "emuera-em", AnalysisLevel: "full"})
			found := false
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA146" && diagnostic.Line == 3 {
					found = true
				}
				if diagnostic.Severity == Error && diagnostic.Code != "ERA146" {
					t.Fatalf("invalid assignment fixture: %+v", result.Diagnostics)
				}
			}
			if !found {
				t.Fatalf("assignment division was not checked: %+v", result.Diagnostics)
			}
		})
	}
}

func TestPlainStringAssignmentEvaluatesOnlyFormattedFragments(t *testing.T) {
	for _, level := range []string{"light", "medium", "full"} {
		t.Run(level, func(t *testing.T) {
			result := analyzeFixture(t, map[string]string{
				facadeTestFile: "@MAIN\n#DIMS USER_S\nLOCALS = 1/0\nUSER_S = 1/0\nUSER_S = TOSTR(1/0)\nUSER_S = {1/0}\nUSER_S = %TOSTR(1/0)%\nUSER_S '= TOSTR(1/0)\nRETURN\n",
			}, Options{Engine: "emuera-em", AnalysisLevel: level})
			var lines []int
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA146" {
					lines = append(lines, diagnostic.Line)
				} else if diagnostic.Severity == Error {
					t.Fatalf("invalid string fixture: %+v", result.Diagnostics)
				}
			}
			if !slices.Equal(lines, []int{6, 7, 8}) {
				t.Fatalf("plain string assignment divisions = %v; diagnostics = %+v", lines, result.Diagnostics)
			}
		})
	}
}

func TestAssignmentEvaluatesValueBeforeTargetIndexes(t *testing.T) {
	for _, test := range []struct {
		divisor string
		want    bool
	}{{"USER_X", true}, {"USER_X-1", false}} {
		result := analyzeFixture(t, map[string]string{facadeTestFile: "@MAIN\n#DIM USER_X\n#DIM USER_A,2\nUSER_X=0\nUSER_A:(++USER_X)=1/(" + test.divisor + ")\nRETURN\n"}, Options{Engine: "emuera-em", AnalysisLevel: "full"})
		found := false
		for _, diagnostic := range result.Diagnostics {
			if diagnostic.Code == "ERA146" && diagnostic.Line == 5 {
				found = true
			} else if diagnostic.Severity == Error {
				t.Fatalf("invalid assignment fixture: %+v", result.Diagnostics)
			}
		}
		if found != test.want {
			t.Fatalf("divisor %s: ERA146=%v, want %v: %+v", test.divisor, found, test.want, result.Diagnostics)
		}
	}
}

func TestStringAssignmentUsesEachFunctionTypeBinding(t *testing.T) {
	result := analyzeFixture(t, map[string]string{
		"globals.erh":  "#DIMS USER_GLOBAL\n",
		facadeTestFile: "@NUM\n#DIM USER_N\nUSER_N = 1/0\nRETURN\n@TEXT\n#DIMS USER_TEXT\nUSER_TEXT = 1/0\nRETURN\n@FORMAL(ARG)\nARG = 1/0\nRETURN\n@UNRELATED\nUSER_GLOBAL = 1/0\nRETURN\n@MAIN\nCALL NUM\nCALL TEXT\nCALL FORMAL, 0\nCALL UNRELATED\nRETURN\n",
	}, Options{Engine: "emuera-em", AnalysisLevel: "full"})
	var lines []int
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA146" {
			lines = append(lines, diagnostic.Line)
		} else if diagnostic.Severity == Error {
			t.Fatalf("invalid type-binding fixture: %+v", result.Diagnostics)
		}
	}
	if !slices.Equal(lines, []int{3, 10}) {
		t.Fatalf("type-binding division lines = %v: %+v", lines, result.Diagnostics)
	}
}

func TestIgnoredLateStringDeclarationDoesNotShadowSystemVariable(t *testing.T) {
	result := analyzeFixture(t, map[string]string{
		facadeTestFile: "@FORWARD\nS = 1/0\n#DIMS S\nRETURN\n@MAIN\nRETURN\n",
	}, Options{Engine: "emuera-em", AnalysisLevel: "full"})
	var division, ignored bool
	for _, diagnostic := range result.Diagnostics {
		division = division || diagnostic.Code == "ERA146" && diagnostic.Line == 2
		ignored = ignored || diagnostic.Code == "ERA042" && diagnostic.Line == 3
	}
	if !division || !ignored {
		t.Fatalf("division=%v ignored=%v: %+v", division, ignored, result.Diagnostics)
	}
	control := analyzeFixture(t, map[string]string{
		facadeTestFile: "@FORWARD\n#DIMS USER_S\nUSER_S = 1/0\nRETURN\n@MAIN\nRETURN\n",
	}, Options{Engine: "emuera-em", AnalysisLevel: "full"})
	for _, diagnostic := range control.Diagnostics {
		if diagnostic.Code == "ERA146" {
			t.Fatalf("raw string assignment was evaluated as arithmetic: %+v", diagnostic)
		}
	}
}

func TestPlainStringAssignmentDoesNotCertifyQuotedValue(t *testing.T) {
	result := analyzeFixture(t, map[string]string{
		facadeTestFile: "@MAIN\n#DIMS USER_S\nUSER_S = \"x\"\nIF USER_S == \"x\"\nPRINTL impossible\nENDIF\nRETURN\n",
	}, Options{Engine: "emuera-em", AnalysisLevel: "full"})
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" {
			t.Fatalf("plain string assignment certified a quoted value: %+v", result.Diagnostics)
		}
	}
}
