package analysis

import (
	"strings"
	"testing"
)

func TestForwardGlobalInitializersAreValidated(t *testing.T) {
	result := analyzeInitialValueFiles(t, map[string]string{
		"global.erh": "#DIM USER_A = USER_B\n#DIM USER_B\n",
	})
	if !hasInitialValueCandidate(result, "ERA170", 1) {
		t.Fatalf("forward mutable initializer was accepted: %#v", result.Candidates)
	}
}

func TestForwardConstantDimensionsResolveAndValidate(t *testing.T) {
	for name, source := range map[string]string{
		"valid":    "#DIM USER_A, USER_CONST\n#DIM CONST USER_CONST = 2\n",
		"divzero":  "#DIM USER_A, 1 / USER_ZERO\n#DIM USER_ZERO\n",
		"overflow": "#DIM USER_A, USER_MAX + 1\n#DIM CONST USER_MAX = 1000000\n",
	} {
		t.Run(name, func(t *testing.T) {
			result := analyzeInitialValueFiles(t, map[string]string{"global.erh": source})
			if name == "valid" {
				if hasInitialValueCandidate(result, "ERA151", 1) || hasInitialValueCandidate(result, "ERA170", 1) {
					t.Fatalf("valid forward dimension was rejected: %#v", result.Candidates)
				}
				return
			}
			if !hasInitialValueCandidate(result, "ERA151", 1) && !hasInitialValueCandidate(result, "ERA170", 1) {
				t.Fatalf("invalid forward dimension was accepted: %#v", result.Candidates)
			}
		})
	}
}

func TestMetadataOptionalArgumentsFollowLoaderRules(t *testing.T) {
	tests := map[string]map[string]string{
		"mutable": {"global.erh": "#DIM USER_DIM\n#DIM USER_A = GETNUM(ITEMPRICE, \"KEY\", USER_DIM)\n", "main.erb": "@MAIN\nRETURN\n"},
		"array":   {"global.erh": "#DIM USER_DIMS, 2 = 1, 1\n", "main.erb": "@F(ARG = GETNUM(ITEMPRICE, \"KEY\", USER_DIMS))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n"},
		"default": {"global.erh": "#DIM USER_DIM\n", "main.erb": "@F(ARG=GETNUM(ITEMPRICE, \"KEY\", USER_DIM))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n"},
	}
	want := map[string][]string{"mutable": {"USER_DIM", "USER_A"}, "array": {"USER_DIMS"}, "default": {"USER_DIM"}}
	for name, files := range tests {
		t.Run(name, func(t *testing.T) {
			result := analyzeCleanInitialValueFiles(t, files)
			if len(result.Candidates) != 0 {
				t.Fatalf("loader-valid metadata expression was rejected: %#v", result.Candidates)
			}
			for _, globalName := range want[name] {
				found := false
				for _, global := range result.Globals {
					found = found || global.Name == globalName && global.Known
				}
				if !found {
					t.Fatalf("global %s was not loaded: %#v", globalName, result.Globals)
				}
			}
		})
	}
}

func TestSystemHeaderVariablesUseNativeInitialState(t *testing.T) {
	for _, test := range []struct {
		name  string
		fault bool
	}{{"TARGET", false}, {"CHARANUM", true}, {"RESULT", true}} {
		t.Run(test.name, func(t *testing.T) {
			result := analyzeCleanInitialValueFiles(t, map[string]string{
				"main.erb": "@F(ARG=GETNUM(ITEMPRICE, \"KEY\", 1/" + test.name + "))\n#FUNCTION\nRETURNF 0\n@MAIN\nRETURN\n",
			})
			fault := false
			for _, candidate := range result.Candidates {
				fault = fault || candidate.Code == "ERA176" && candidate.At.Line == 1 && strings.Contains(candidate.Message, "division or remainder by zero")
			}
			wantCount := 0
			if test.fault {
				wantCount = 1
			}
			if fault != test.fault || len(result.Candidates) != wantCount {
				t.Fatalf("system initial-state fault = %t, want %t: %#v", fault, test.fault, result.Candidates)
			}
		})
	}
}

func TestFunctionHeadersShareLoaderMutationState(t *testing.T) {
	result := analyzeInitialValueFiles(t, map[string]string{
		"global.erh": "#DIM USER_DIM = 0\n",
		"main.erb":   "@F1(ARG=GETNUM(ITEMPRICE, \"KEY\", ++USER_DIM))\n#FUNCTION\nRETURNF ARG\n@F2(ARG=GETNUM(ITEMPRICE, \"KEY\", 1 / USER_DIM))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	if hasInitialValueCandidate(result, "ERA176", 4) {
		t.Fatalf("loader mutation was lost between function headers: %#v", result.Candidates)
	}
}

func TestLoaderMutationFollowsEvaluatedExpressionOrder(t *testing.T) {
	for name, source := range map[string]string{
		"postfix":           "#DIM USER_DIM = 0\n#DIM USER_ARRAY, 1\n@F1(ARG=GETNUM(ITEMPRICE, \"KEY\", USER_DIM++))\n#FUNCTION\nRETURNF ARG\n@F2(ARG=GETNUM(ITEMPRICE, \"KEY\", 1 / USER_DIM))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
		"shortcircuit":      "#DIM USER_DIM = 0\n@F1(ARG=GETNUM(ITEMPRICE, \"KEY\", 0 && ++USER_DIM))\n#FUNCTION\nRETURNF ARG\n@F2(ARG=GETNUM(ITEMPRICE, \"KEY\", 1 / USER_DIM))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
		"conditional":       "#DIM USER_DIM = 0\n@F1(ARG=GETNUM(ITEMPRICE, \"KEY\", 0 ? ++USER_DIM # USER_DIM))\n#FUNCTION\nRETURNF ARG\n@F2(ARG=GETNUM(ITEMPRICE, \"KEY\", 1 / USER_DIM))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
		"metadata-selector": "#DIM USER_DIM = 0\n#DIM USER_ARRAY, 1\n@F1(ARG=GETNUM(USER_ARRAY:(++USER_DIM), \"KEY\", 0))\n#FUNCTION\nRETURNF ARG\n@F2(ARG=GETNUM(ITEMPRICE, \"KEY\", 1 / USER_DIM))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	} {
		t.Run(name, func(t *testing.T) {
			at := strings.Index(source, "@F1")
			result := analyzeInitialValueFiles(t, map[string]string{
				"global.erh": source[:at],
				"main.erb":   source[at:],
			})
			if name == "postfix" {
				if hasInitialValueCandidate(result, "ERA176", 4) {
					t.Fatalf("postfix mutation was not applied: %#v", result.Candidates)
				}
				return
			}
			if !hasInitialValueCandidate(result, "ERA176", 4) {
				t.Fatalf("unevaluated loader mutation changed state: %#v", result.Candidates)
			}
		})
	}
}

func TestStaticInitializersSeeResolvedGlobalConstants(t *testing.T) {
	result := analyzeInitialValueFiles(t, map[string]string{
		"global.erh": "#DIM CONST USER_CONST_A = USER_CONST_B\n#DIM CONST USER_CONST_B = 1\n",
		"main.erb":   "@F(ARG=GETNUM(ITEMPRICE, \"KEY\", USER_DIM))\n#DIM STATIC USER_DIM = USER_CONST_A\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	if hasInitialValueCandidate(result, "ERA176", 1) {
		t.Fatalf("resolved global constant was rejected by a static initializer: %#v", result.Candidates)
	}
}

func TestStringConstantsReachLoaderChecks(t *testing.T) {
	for name, source := range map[string]string{
		"varsize": "#DIMS CONST USER_NAME = \"MISSING_ARRAY\"\n@F(ARG = VARSIZE(USER_NAME))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
		"folded":  "#DIMS CONST USER_NAME = TOSTR(1)\n@F(ARG = VARSIZE(USER_NAME))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	} {
		t.Run(name, func(t *testing.T) {
			at := strings.IndexByte(source, '\n')
			result := analyzeInitialValueFiles(t, map[string]string{
				"global.erh": source[:at+1],
				"main.erb":   source[at+1:],
			})
			if !hasInitialValueCandidate(result, "ERA176", 1) {
				t.Fatalf("missing constant string lookup was accepted: %#v", result.Candidates)
			}
		})
	}
}

func TestStringConstantDefaultTypeIsChecked(t *testing.T) {
	result := analyzeInitialValueFiles(t, map[string]string{
		"global.erh": "#DIMS CONST USER_TEXT = \"text\"\n",
		"main.erb":   "@F(ARG = USER_TEXT)\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	if !hasInitialValueCandidate(result, "ERA176", 1) {
		t.Fatalf("string constant was accepted as a numeric default: %#v", result.Candidates)
	}
}

func TestLocalForwardDeclarationsAreRejectedWhenNativeCannotRetry(t *testing.T) {
	for name, source := range map[string]string{
		"initializer": "@MAIN\n#DIM USER_A = USER_B\n#DIM USER_B\nRETURN\n",
		"dimension":   "@MAIN\n#DIM USER_A, USER_SIZE\n#DIM CONST USER_SIZE = 1000001\nRETURN\n",
	} {
		t.Run(name, func(t *testing.T) {
			result := analyzeInitialValueFiles(t, map[string]string{"main.erb": source})
			code := "ERA170"
			if name == "dimension" {
				code = "ERA151"
			}
			if !hasInitialValueCandidate(result, code, 2) {
				t.Fatalf("invalid local forward declaration was accepted: %#v", result.Candidates)
			}
		})
	}
}
