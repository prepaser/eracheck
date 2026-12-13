package integration

import (
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestMetadataResourceGuardsCoverMapDataTableAndGraphics(t *testing.T) {
	for _, expression := range []string{
		`MAP_HAS("missing", TOSTR(1/0))`,
		`MAP_FROMXML("missing", TOSTR(1/0))`,
		`DT_NOCASE("missing", 1/0)`,
		`GSETCOLOR(0, 1/0, 0, 0)`,
	} {
		t.Run(expression, func(t *testing.T) {
			result := analyzeMetadataDefault(t, "emuera-em", "@MAIN\n#DIM USER_N = GETNUM(ITEMPRICE, \"KEY\", "+expression+")\nRETURN\n")
			for _, candidate := range result.Candidates {
				if candidate.Code == "ERA170" && strings.Contains(candidate.Message, "division or remainder by zero") {
					t.Fatalf("missing resource evaluated skipped metadata argument: %#v", result.Candidates)
				}
			}
		})
	}
}

func TestMetadataResourceGuardNormalizesBuiltinNames(t *testing.T) {
	result := analyzeMetadataDefault(t, "emuera-em", "@MAIN\n#DIM USER_N = GETNUM(ITEMPRICE, \"KEY\", xml_get(0, TOSTR(1/0)))\nRETURN\n")
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA170" && strings.Contains(candidate.Message, "division or remainder by zero") {
			t.Fatalf("case-insensitive resource guard missed: %#v", result.Candidates)
		}
	}
}

func TestMetadataInlineXMLUsesInitializedStringValues(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"global.erh": "#DIMS CONST USER_XML = \"<root/>\"\n",
		"main.erb":   "@MAIN\n#DIM USER_N = GETNUM(ITEMPRICE, \"KEY\", XML_GET(USER_XML, TOSTR(1/0)))\nRETURN\n",
	})
	found := false
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA170" && strings.Contains(candidate.Message, "division or remainder by zero") {
			found = true
		}
	}
	if !found {
		t.Fatalf("initialized inline XML did not keep reachable fault: %#v", result.Candidates)
	}
}

func TestMetadataInlineXMLRejectsPrivateGlobalCollision(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"global.erh": "#DIMS CONST USER_XML = \"<root/>\"\n",
		"main.erb":   "@F\n#DIMS USER_XML = \"<broken\"\n#DIM USER_N = GETNUM(ITEMPRICE, \"KEY\", XML_GET(USER_XML, TOSTR(1/0)))\nRETURN\n@MAIN\nRETURN\n",
	})
	collision := false
	for _, candidate := range result.Candidates {
		collision = collision || candidate.Code == "ERA170" && strings.Contains(candidate.Message, "already used by a global variable")
	}
	if !collision || !metadataDivisionByZero(result.Candidates) {
		t.Fatalf("global remained unavailable after rejected private collision: %#v", result.Candidates)
	}
}

func TestMetadataInlineXMLKeepsGlobalWhenOtherFunctionShadowsName(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"global.erh": "#DIMS CONST USER_XML = \"<root/>\"\n",
		"main.erb":   "@OTHER\n#DIMS USER_XML = \"<broken\"\nRETURN\n@MAIN\n#DIM USER_N = GETNUM(ITEMPRICE, \"KEY\", XML_GET(USER_XML, TOSTR(1/0)))\nRETURN\n",
	})
	if !metadataDivisionByZero(result.Candidates) {
		t.Fatalf("global XML string was shadowed by another function: %#v", result.Candidates)
	}
}

func TestMetadataInlineXMLUnknownValiditySkipsDependentFault(t *testing.T) {
	result := analyzeMetadataDefault(t, "emuera-em", "@MAIN\n#DIM USER_N = GETNUM(ITEMPRICE, \"KEY\", XML_GET(\"<!DOCTYPE r [<!ENTITY x '&x;'>]><r>&x;</r>\", TOSTR(1/0)))\nRETURN\n")
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA170" && strings.Contains(candidate.Message, "division or remainder by zero") {
			t.Fatalf("unknown XML validity made dependent fault definite: %#v", result.Candidates)
		}
	}
}

func TestMetadataFormattedXMLDoesNotAssumeRawSkeletonLoads(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"global.erh": "#DIMS CONST USER_TEXT = \"<broken\"\n",
		"main.erb":   "@MAIN\n#DIM USER_N = GETNUM(ITEMPRICE, \"KEY\", XML_GET(@\"<root>%USER_TEXT%</root>\", TOSTR(1/0)))\nRETURN\n",
	})
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA170" && strings.Contains(candidate.Message, "division or remainder by zero") {
			t.Fatalf("formatted XML skeleton made an unreachable fault definite: %#v", result.Candidates)
		}
	}
}

func TestMetadataXMLReplaceEvaluatesPayloadBeforeMissingLookup(t *testing.T) {
	result := analyzeMetadataDefault(t, "emuera-em", "@MAIN\n#DIM USER_N = GETNUM(ITEMPRICE, \"KEY\", XML_REPLACE(0, \"/root\", TOSTR(1/0)))\nRETURN\n")
	found := false
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA170" && strings.Contains(candidate.Message, "division or remainder by zero") {
			found = true
		}
	}
	if !found {
		t.Fatalf("reachable XML replacement payload was not checked: %#v", result.Candidates)
	}
}

func TestMetadataXMLReplaceStillChecksReachableResourceKey(t *testing.T) {
	result := analyzeMetadataDefault(t, "emuera-em", "@MAIN\n#DIM USER_N = GETNUM(ITEMPRICE, \"KEY\", XML_REPLACE(1/0, \"/root\", \"<x/>\"))\nRETURN\n")
	if !metadataDivisionByZero(result.Candidates) {
		t.Fatalf("reachable XML replacement key was not checked: %#v", result.Candidates)
	}
}

func TestMetadataXMLReplaceSkipsKeyAfterInvalidPayload(t *testing.T) {
	result := analyzeMetadataDefault(t, "emuera-em", `@MAIN
#DIM USER_N = GETNUM(ITEMPRICE, "KEY", XML_REPLACE(1/0, "/root", "<broken"))
RETURN
`)
	if metadataDivisionByZero(result.Candidates) {
		t.Fatalf("invalid replacement payload made skipped key fault definite: %#v", result.Candidates)
	}
}

func TestMetadataXMLReplaceSkipsPathAfterInvalidInlinePayload(t *testing.T) {
	result := analyzeMetadataDefault(t, "emuera-em", `@MAIN
#DIM USER_N = GETNUM(ITEMPRICE, "KEY", XML_REPLACE("<root/>", TOSTR(1/0), "<broken"))
RETURN
`)
	if metadataDivisionByZero(result.Candidates) {
		t.Fatalf("invalid inline replacement payload made path fault definite: %#v", result.Candidates)
	}
}

func TestMetadataXMLMutationChecksPreLookupFlags(t *testing.T) {
	for _, expression := range []string{
		`XML_ADDNODE(0, "/root", "<x/>", 1/0)`,
		`XML_ADDATTRIBUTE(0, "/root", "name", "value", 1/0)`,
	} {
		t.Run(expression, func(t *testing.T) {
			result := analyzeMetadataDefault(t, "emuera-em", "@MAIN\n#DIM USER_N = GETNUM(ITEMPRICE, \"KEY\", "+expression+")\nRETURN\n")
			if !metadataDivisionByZero(result.Candidates) {
				t.Fatalf("pre-lookup XML flag was not checked: %#v", result.Candidates)
			}
		})
	}
}

func TestMetadataXMLMutationSkipsPayloadWhenPathIsEmpty(t *testing.T) {
	result := analyzeMetadataDefault(t, "emuera-em", `@MAIN
#DIM USER_N = GETNUM(ITEMPRICE, "KEY", XML_ADDNODE("<root/>", "/missing", TOSTR(1/0)))
RETURN
`)
	if metadataDivisionByZero(result.Candidates) {
		t.Fatalf("empty XML path evaluated skipped payload: %#v", result.Candidates)
	}
}

func TestMetadataXMLMutationChecksPayloadWhenPathIsNonEmpty(t *testing.T) {
	result := analyzeMetadataDefault(t, "emuera-em", `@MAIN
#DIM USER_N = GETNUM(ITEMPRICE, "KEY", XML_ADDNODE("<root/>", "/root", TOSTR(1/0)))
RETURN
`)
	if !metadataDivisionByZero(result.Candidates) {
		t.Fatalf("non-empty XML path skipped reachable payload: %#v", result.Candidates)
	}
}

func TestMetadataXMLMutationDoesNotAssumeUnknownPathSelection(t *testing.T) {
	result := analyzeMetadataDefault(t, "emuera-em", `@MAIN
#DIM USER_N = GETNUM(ITEMPRICE, "KEY", XML_ADDNODE("<root/>", USER_PATH, TOSTR(1/0)))
RETURN
`)
	if metadataDivisionByZero(result.Candidates) {
		t.Fatalf("unknown XML path made optional payload definite: %#v", result.Candidates)
	}
}

func metadataDivisionByZero(candidates []model.DiagnosticCandidate) bool {
	for _, candidate := range candidates {
		if candidate.Code == "ERA170" && strings.Contains(candidate.Message, "division or remainder by zero") {
			return true
		}
	}
	return false
}
