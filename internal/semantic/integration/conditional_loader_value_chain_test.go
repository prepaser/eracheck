package integration

import "testing"

func TestUncertainLoaderValueDoesNotSeedFollowingNamedWrite(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"global.erh": "#DIM USER_X = 0\n#DIM USER_Y = 0\n",
		"main.erb":   "[IF_FEATURE]\n@OPTIONAL(ARG=GETNUM(ITEMPRICE,\"KEY\",SETVAR(\"USER_X\",1)))\n#FUNCTION\nRETURNF ARG\n[ENDIF]\n@F2(ARG=GETNUM(ITEMPRICE,\"KEY\",SETVAR(\"USER_Y\",USER_X)))\n#FUNCTION\nRETURNF ARG\n@F3(ARG=GETNUM(ITEMPRICE,\"KEY\",1/USER_Y))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA176" && candidate.At.Line == 9 {
			t.Fatalf("uncertain value seeded a following named write: %#v", result.Candidates)
		}
	}
}
