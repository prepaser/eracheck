package integration

import (
	"strings"
	"testing"
)

func TestDefaultStateSurvivesLoaderMutation(t *testing.T) {
	result := analyzeMetadataDefault(t, "emuera-em", "@F(ARG:0=0, ARG:1=1/(__INT_MAX__-__INT_MAX__))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n")
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA176" && strings.Contains(candidate.Message, "argument 2 has division or remainder by zero") {
			return
		}
	}
	t.Fatalf("loader mutation erased constants for the later default: %#v", result.Candidates)
}

func TestPositiveRandMetadataBoundsRemainCompileTime(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em"} {
		for _, expression := range []string{"RAND:1", "RAND:(1+0)", "SIGN(RAND:1)", "0 ? RAND:1 # RAND:1"} {
			t.Run(engine+"/"+expression, func(t *testing.T) {
				result := analyzeMetadataDefault(t, engine, "@F(ARG=GETNUM(ITEMPRICE, \"KEY\", "+expression+"))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n")
				for _, candidate := range result.Candidates {
					if candidate.Code == "ERA176" {
						t.Fatalf("positive RAND bound was rejected: %#v", result.Candidates)
					}
				}
			})
		}
	}
}

func TestDisabledRandZeroMetadataBoundIsRejected(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em"} {
		t.Run(engine, func(t *testing.T) {
			result := analyzeMetadataDefault(t, engine, "@F(ARG=GETNUM(ITEMPRICE, \"KEY\", RAND:0))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n")
			for _, candidate := range result.Candidates {
				if candidate.Code == "ERA176" {
					return
				}
			}
			t.Fatalf("disabled RAND zero bound was accepted: %#v", result.Candidates)
		})
	}
}

func TestSystemLoaderMutationsReachLaterHeaders(t *testing.T) {
	result := analyzeMetadataDefault(t, "emuera-em", "@F1(ARG=GETNUM(ITEMPRICE, \"KEY\", ++RESULT))\n#FUNCTION\nRETURNF ARG\n@F2(ARG=GETNUM(ITEMPRICE, \"KEY\", 1/RESULT))\n#FUNCTION\nRETURNF ARG\n@F3(ARG=GETNUM(ITEMPRICE, \"KEY\", ++TARGET))\n#FUNCTION\nRETURNF ARG\n@F4(ARG=GETNUM(ITEMPRICE, \"KEY\", 1/TARGET))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n")
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA176" && strings.Contains(candidate.Message, "division or remainder by zero") {
			t.Fatalf("system loader mutation did not reach the later header: %#v", result.Candidates)
		}
	}
}

func TestConditionalDefaultDoesNotCertifyLoaderMutation(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"global.erh": "#DIM USER_DIM = 0\n",
		"main.erb":   "[IF_FEATURE]\n@OPTIONAL(ARG=GETNUM(ITEMPRICE, \"KEY\", ++USER_DIM))\n#FUNCTION\nRETURNF ARG\n[ENDIF]\n@F2(ARG=GETNUM(ITEMPRICE, \"KEY\", 1/(USER_DIM-1)))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA176" && candidate.At.Line == 6 {
			t.Fatalf("conditional default certified loader state: %#v", result.Candidates)
		}
	}
}
