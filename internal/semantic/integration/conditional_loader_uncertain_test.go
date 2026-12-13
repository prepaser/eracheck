package integration

import "testing"

func TestUncertainHeaderLoaderMutationDoesNotPublishPossibleState(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"global.erh": "#DIM USER_A = 0\n#DIM USER_B = 0\n",
		"main.erb":   "[IF_FEATURE]\n@OPTIONAL(ARG=GETNUM(ITEMPRICE, \"KEY\", USER_A++ && ++USER_B))\n#FUNCTION\nRETURNF ARG\n[ENDIF]\n@F2(ARG=GETNUM(ITEMPRICE, \"KEY\", 1/USER_B))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA176" && candidate.At.Line == 6 {
			t.Fatalf("possible conditional mutation became a definite loader value: %#v", result.Candidates)
		}
	}
}
