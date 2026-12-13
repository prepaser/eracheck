package integration

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func typeStringHasCandidate(result model.SemanticResult, code string) bool {
	for _, candidate := range result.Candidates {
		if candidate.Code == code {
			return true
		}
	}
	return false
}

func TestConditionalStringInitializerPreservesType(t *testing.T) {
	valid := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"main.erb": "@MAIN\n#DIMS USER_TEXT=(1?\"a\"#\"b\")\nRETURN\n",
	})
	if typeStringHasCandidate(valid, "ERA170") {
		t.Fatalf("valid conditional string initializer rejected: %#v", valid.Candidates)
	}
	invalid := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"main.erb": "@MAIN\n#DIM USER_NUMBER=(1?\"a\"#\"b\")\nRETURN\n",
	})
	if !typeStringHasCandidate(invalid, "ERA170") {
		t.Fatalf("numeric conditional string initializer accepted: %#v", invalid.Candidates)
	}
}

func TestEmptyGlobalStringConstantRemainsKnown(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"global.erh": "#DIMS CONST USER_TEXT=\"\"\n",
		"main.erb":   "@F(ARG=USER_TEXT)\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	if !typeStringHasCandidate(result, "ERA176") {
		t.Fatalf("empty string type mismatch was missed: %#v", result.Candidates)
	}
}

func TestMetadataSkippedBranchStillShortCircuitsDeclaration(t *testing.T) {
	for _, test := range []struct {
		name, expression string
		wantError        bool
	}{
		{name: "direct", expression: `GETNUM(ITEMPRICE,"KEY",0&&(1/0))`, wantError: false},
		{name: "nested", expression: `1+GETNUM(ITEMPRICE,"KEY",0&&(1/0))`, wantError: false},
		{name: "executed", expression: `GETNUM(ITEMPRICE,"KEY",1&&(1/0))`, wantError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
				"main.erb": "@MAIN\n#DIM USER_VALUE=" + test.expression + "\nRETURN\n",
			})
			if typeStringHasCandidate(result, "ERA170") != test.wantError {
				t.Fatalf("metadata arithmetic result = %#v, want error=%v", result.Candidates, test.wantError)
			}
		})
	}
}
