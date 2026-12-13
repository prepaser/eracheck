package integration

import "testing"

func TestNestedFormattedMethodArgumentPreservesDynamicProvenance(t *testing.T) {
	result := analyzeMetadataDefault(t, "emuera-em", "@F(ARG=GETNUM(ITEMPRICE,\"KEY\",VARSIZE(@\"\\@1?USER_A#(\\@\" + \"\")))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n")
	if hasDefaultError(result, "ERA176") {
		t.Fatalf("nested formatted argument was treated as an unexpanded literal: %#v", result.Candidates)
	}
}
