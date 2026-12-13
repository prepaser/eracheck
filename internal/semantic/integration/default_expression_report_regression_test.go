package integration

import (
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestCompatibleNegativeRandMetadataBound(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"emuera.config": "Imitate behavior for RAND:YES\nCompatiRAND:YES\n",
		"main.erb":      "@F(ARG=GETNUM(ITEMPRICE, \"KEY\", RAND:-1))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	if hasDefaultError(result, "ERA176") {
		t.Fatalf("compatible negative RAND bound was rejected: %#v", result.Candidates)
	}
}

func TestMetadataIndexUsesInitializedMutableValue(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"global.erh": "#DIM USER_INDEX = POWER(2,0)\n#DIM USER_ARRAY, 2 = 1, 1\n",
		"main.erb":   "@F(ARG=GETNUM(ITEMPRICE, \"KEY\", USER_ARRAY:(USER_INDEX % 1)))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	if hasDefaultError(result, "ERA176") {
		t.Fatalf("initialized metadata index was rejected: %#v", result.Candidates)
	}
}

func TestMetadataIndexUsesInexactInitializedValue(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"global.erh": "#DIM USER_INDEX = LOG(2)\n#DIM USER_ARRAY, 2 = 1, 1\n",
		"main.erb":   "@F(ARG=GETNUM(ITEMPRICE, \"KEY\", USER_ARRAY:(USER_INDEX % 1)))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	if hasDefaultError(result, "ERA176") {
		t.Fatalf("initialized but inexact metadata index was rejected: %#v", result.Candidates)
	}
}

func TestMetadataIndexRemainsEvaluableAcrossConditionalMutation(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"global.erh": "#DIM USER_X = 0\n#DIM USER_ARRAY, 2 = 0, 1\n",
		"main.erb":   "[IF_FEATURE]\n@OPTIONAL(ARG=GETNUM(ITEMPRICE,\"KEY\",++USER_X))\n#FUNCTION\nRETURNF ARG\n[ENDIF]\n@F2(ARG=GETNUM(ITEMPRICE,\"KEY\",1/(USER_ARRAY:USER_X)))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	if hasDefaultError(result, "ERA176") {
		t.Fatalf("conditional loader index was rejected: %#v", result.Candidates)
	}
}

func TestIgnoredMetadataSelectorSkipsFoldabilityAndLiteralFaults(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"global.erh": "#DIM USER_ARRAY, 2\n",
		"main.erb":   "@F(ARG=GETNUM(USER_ARRAY:(STRCOUNT(\"a\", \"(\")), \"KEY\"))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	if hasDefaultError(result, "ERA176") {
		t.Fatalf("ignored metadata selector was evaluated: %#v", result.Candidates)
	}
}

func TestMetadataArithmeticHonorsShortCircuit(t *testing.T) {
	result := analyzeMetadataDefault(t, "emuera-em", "@F(ARG=GETNUM(ITEMPRICE, \"KEY\", 0 && (1/0)))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n")
	if hasDefaultError(result, "ERA176") {
		t.Fatalf("short-circuited metadata branch was rejected: %#v", result.Candidates)
	}
}

func TestFormattedRegexDefaultUsesRuntimeExpansion(t *testing.T) {
	for name, pattern := range map[string]string{"interpolation": `@"({1})"`, "conditional": `@"\@1?1#(\@"`} {
		t.Run(name, func(t *testing.T) {
			result := analyzeMetadataDefault(t, "emuera-em", "@F(ARG=STRCOUNT(\"1\", "+pattern+"))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n")
			if hasDefaultError(result, "ERA176") {
				t.Fatalf("formatted regex was validated before expansion: %#v", result.Candidates)
			}
		})
	}
}

func TestFormattedArgumentDoesNotHideOtherArgumentFaults(t *testing.T) {
	result := analyzeMetadataDefault(t, "emuera-em", "@F(ARG=GETNUM(ITEMPRICE, \"KEY\", REGEXPMATCH(@\"a\", \"(\")))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n")
	if !hasDefaultError(result, "ERA176") {
		t.Fatalf("invalid plain regex argument was hidden by formatted sibling: %#v", result.Candidates)
	}
}

func TestMetadataIndexRequiresNumericBuiltinResult(t *testing.T) {
	valid := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"global.erh": "#DIM USER_ARRAY, 2 = 1, 1\n",
		"main.erb":   "@F(ARG=GETNUM(ITEMPRICE,\"KEY\",USER_ARRAY:(GETTIME() % 1)))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	if hasDefaultError(valid, "ERA176") {
		t.Fatalf("numeric GETTIME index was rejected: %#v", valid.Candidates)
	}
	invalid := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"global.erh": "#DIM USER_ARRAY, 2 = 1, 1\n",
		"main.erb":   "@F(ARG=GETNUM(ITEMPRICE,\"KEY\",USER_ARRAY:(GETTIMES() % 1)))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	if !hasDefaultError(invalid, "ERA176") {
		t.Fatalf("string GETTIMES index was accepted: %#v", invalid.Candidates)
	}
}

func TestMetadataIndexAllowsStringArgumentsToNumericBuiltin(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"global.erh": "#DIM USER_ARRAY, 2 = 1, 1\n",
		"main.erb":   "@F(ARG=GETNUM(ITEMPRICE,\"KEY\",USER_ARRAY:(STRLENS(\"a\")-1)))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	if hasDefaultError(result, "ERA176") {
		t.Fatalf("numeric builtin with a string argument was rejected: %#v", result.Candidates)
	}
}

func TestUnknownSTRLENMethodRemainsRejected(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"global.erh": "#DIM USER_ARRAY, 2 = 1, 1\n",
		"main.erb":   "@F(ARG=GETNUM(ITEMPRICE,\"KEY\",USER_ARRAY:(STRLEN(\"a\")-1)))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	if !hasDefaultError(result, "ERA176") {
		t.Fatalf("unknown STRLEN method was accepted: %#v", result.Candidates)
	}
}

func TestMetadataIndexAllowsInitializedNestedArrayReference(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"global.erh": "#DIM USER_ARRAY, 2 = 1, 1\n",
		"main.erb":   "@F(ARG=GETNUM(ITEMPRICE,\"KEY\",USER_ARRAY:(USER_ARRAY:0-1)))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	if hasDefaultError(result, "ERA176") {
		t.Fatalf("initialized nested array index was rejected: %#v", result.Candidates)
	}
}

func hasDefaultError(result model.SemanticResult, code string) bool {
	for _, candidate := range result.Candidates {
		if candidate.Code == code {
			return true
		}
	}
	return false
}

func hasDefaultErrorAt(result model.SemanticResult, line int, message string) bool {
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA176" && candidate.At.Line == line && strings.Contains(candidate.Message, message) {
			return true
		}
	}
	return false
}
