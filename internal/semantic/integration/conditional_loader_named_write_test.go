package integration

import "testing"

func TestUncertainHeaderNamedWriteDoesNotPublishPossibleState(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"global.erh": "#DIM USER_X = 0\n",
		"main.erb":   "[IF_FEATURE]\n@OPTIONAL(ARG=GETNUM(ITEMPRICE,\"KEY\",SETVAR(\"USER_X\",1)))\n#FUNCTION\nRETURNF ARG\n[ENDIF]\n@F2(ARG=GETNUM(ITEMPRICE,\"KEY\",1/USER_X))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA176" && candidate.At.Line == 6 {
			t.Fatalf("possible named mutation became definite loader state: %#v", result.Candidates)
		}
	}
}

func TestDefiniteHeaderNamedWriteUpdatesLoaderState(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"global.erh": "#DIM USER_X = 0\n",
		"main.erb":   "@F1(ARG=GETNUM(ITEMPRICE,\"KEY\",SETVAR(\"USER_X\",1)))\n#FUNCTION\nRETURNF ARG\n@F2(ARG=GETNUM(ITEMPRICE,\"KEY\",1/USER_X))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	if hasDefaultError(result, "ERA176") {
		t.Fatalf("definite named mutation was not replayed: %#v", result.Candidates)
	}
}

func TestUncertainMixedNamedWriteInvalidatesAllLoaderState(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"global.erh": "#DIM USER_X = 0\n#DIM USER_KNOWN = 0\n#DIMS USER_TARGET = \"USER_X\"\n",
		"main.erb":   "[IF_FEATURE]\n@OPTIONAL(ARG=GETNUM(ITEMPRICE,\"KEY\",SETVAR(USER_TARGET,1)+ ++USER_KNOWN))\n#FUNCTION\nRETURNF ARG\n[ENDIF]\n@F2(ARG=GETNUM(ITEMPRICE,\"KEY\",1/USER_X))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA176" && candidate.At.Line == 6 {
			t.Fatalf("mixed possible mutations published a stale loader value: %#v", result.Candidates)
		}
	}
}
