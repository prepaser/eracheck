package integration

import (
	"fmt"
	"strings"
	"testing"
)

func TestCollidingSourcesWidenOnlyPossibleLoaderEffects(t *testing.T) {
	for _, test := range []struct {
		name, first, alternate string
	}{
		{"header", loaderFunction("MUTATE", "++USER_X"), "@ALTERNATE\nRETURN\n"},
		{"local initializer", "@MUTATE\n#DIM USER_LOCAL=GETNUM(ITEMPRICE,\"KEY\",++USER_X)\nRETURN\n", "@ALTERNATE\nRETURN\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
				"emuera.config": "Sort filenames:YES\n",
				"global.erh":    "#DIM USER_X=0\n#DIM USER_OTHER=0\n#DIM CONST USER_CONST=0\n",
				"A.ERB":         test.first,
				"a.ERB":         test.alternate,
				"z.ERB":         loaderFunction("ZERO", "1/USER_X") + loaderFunction("ONE", "1/(USER_X-1)") + loaderFunction("OTHER", "1/USER_OTHER") + loaderFunction("CONST", "1/USER_CONST") + loaderFunction("SET", `SETVAR("USER_X",1)`) + loaderFunction("AFTER", "1/(USER_X-1)") + "@MAIN\nRETURN\n",
			})
			for _, line := range []int{1, 4} {
				if hasDefaultErrorAt(result, line, "division or remainder by zero") {
					t.Errorf("possible X mutation was made exact at line %d: %#v", line, result.Candidates)
				}
			}
			for _, line := range []int{7, 10, 16} {
				if !hasDefaultErrorAt(result, line, "division or remainder by zero") {
					t.Errorf("unrelated known value lost at line %d: %#v", line, result.Candidates)
				}
			}
		})
	}
}

func TestCollidingHeaderDeclarationsWidenLoaderEffects(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"emuera.config": "Sort filenames:YES\n",
		"0global.erh":   "#DIM USER_X=0\n#DIM USER_OTHER=0\n",
		"A.ERH":         "#DIM USER_LOCAL=GETNUM(ITEMPRICE,\"KEY\",++USER_X)\n",
		"a.ERH":         "#DIM USER_LOCAL=0\n",
		"z.ERB":         loaderFunction("ZERO", "1/USER_X") + loaderFunction("TWO", "1/(USER_X-2)") + loaderFunction("OTHER", "1/USER_OTHER") + "@MAIN\nRETURN\n",
	})
	for _, line := range []int{1, 4} {
		if hasDefaultErrorAt(result, line, "division or remainder by zero") {
			t.Errorf("possible header initialization was made exact at line %d: %#v", line, result.Candidates)
		}
	}
	if !hasDefaultErrorAt(result, 7, "division or remainder by zero") {
		t.Fatalf("unrelated known value lost: %#v", result.Candidates)
	}
}

func TestCollidingHeadersWidenResources(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"emuera.config": "Sort filenames:YES\n",
		"global.erh":    "#DIM USER_X=0\n",
		"A.ERB":         loaderFunction("CREATE", `MAP_CREATE("m")`),
		"a.ERB":         "@ALTERNATE\nRETURN\n",
		"z.ERB":         loaderFunction("CHECK", `MAP_HAS("m",TOSTR(1/USER_X))`) + "@MAIN\nRETURN\n",
	})
	if hasDefaultErrorAt(result, 1, "division or remainder by zero") {
		t.Fatalf("possible resource creation was made exact: %#v", result.Candidates)
	}
}

func TestCollidingSourceWithUnexpandedMacroIsOpaque(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"emuera.config": "Sort filenames:YES\n",
		"global.erh":    "#DIM USER_X=0\n",
		"A.ERB":         "#DEFINE EFFECT GETNUM(ITEMPRICE,\"KEY\",++USER_X)\n@MUTATE(ARG=EFFECT)\n#FUNCTION\nRETURNF ARG\n",
		"a.ERB":         "@ALTERNATE\nRETURN\n",
		"z.ERB":         loaderFunction("ZERO", "1/USER_X") + loaderFunction("ONE", "1/(USER_X-1)") + "@MAIN\nRETURN\n",
	})
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA176" && strings.HasSuffix(candidate.At.File, "z.ERB") && strings.Contains(candidate.Message, "division or remainder by zero") {
			t.Fatalf("unexpanded possible effect was made exact: %#v", result.Candidates)
		}
	}
}

func TestUncertainHeaderFailureWidensLaterDefaults(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"emuera.config": "Sort filenames:YES\n",
		"global.erh":    "#DIM USER_X=0\n",
		"A.ERB":         "@ABS(ARG)\n#FUNCTION\nRETURNF ARG\n",
		"a.ERB":         "@ALTERNATE\nRETURN\n",
		"z.ERB":         "@MAYBE(ARG=ABS(1),ARG:1=GETNUM(ITEMPRICE,\"KEY\",++USER_X))\nRETURN\n",
		"zz.ERB":        loaderFunction("CHECK", "1/USER_X") + "@MAIN\nRETURN\n",
	})
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA176" && strings.HasSuffix(candidate.At.File, "zz.ERB") && strings.Contains(candidate.Message, "division or remainder by zero") {
			t.Fatalf("possibly evaluated later default was ignored: %#v", result.Candidates)
		}
	}
}

func TestUnobservedCollidingSourceWidensLoaderState(t *testing.T) {
	for _, excluded := range []bool{false, true} {
		t.Run(fmt.Sprint(excluded), func(t *testing.T) {
			ignore := ""
			if excluded {
				ignore = "a.ERB\n"
			}
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
				".eracheckignore": ignore,
				"emuera.config":   "Sort filenames:YES\n",
				"global.erh":      "#DIM USER_X=0\n#DIM CONST USER_CONST=0\n",
				"A.ERB":           "@VISIBLE\nRETURN\n",
				"a.ERB":           loaderFunction("MUTATE", "++USER_X"),
				"z.ERB":           loaderFunction("ZERO", "1/USER_X") + loaderFunction("ONE", "1/(USER_X-1)") + loaderFunction("CONST", "1/USER_CONST") + "@MAIN\nRETURN\n",
			})
			for _, candidate := range result.Candidates {
				if candidate.Code == "ERA176" && strings.Contains(candidate.Message, "division or remainder by zero") && (candidate.At.Line == 1 || candidate.At.Line == 4) {
					t.Errorf("unobserved possible mutation was made exact: %#v", result.Candidates)
				}
				if excluded && candidate.Code == "ERA176" && strings.HasSuffix(candidate.At.File, "z.ERB") && strings.Contains(candidate.Message, "not a compile-time term") {
					t.Errorf("uncertain builtin binding was rejected: %#v", result.Candidates)
				}
			}
			if !excluded && !hasDefaultErrorAt(result, 7, "division or remainder by zero") {
				t.Fatalf("immutable constant lost: %#v", result.Candidates)
			}
		})
	}
}
