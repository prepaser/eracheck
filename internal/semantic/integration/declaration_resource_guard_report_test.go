package integration

import "testing"

func TestDeclarationMetadataSkipsMissingResourceArguments(t *testing.T) {
	for _, method := range []string{
		`XML_GET(0, TOSTR(1/0))`,
		`DT_CELL_GET("missing", 1/0, "column")`,
	} {
		t.Run(method, func(t *testing.T) {
			result := analyzeMetadataDefault(t, "emuera-em", "@MAIN\n#DIM USER_N = GETNUM(ITEMPRICE, \"KEY\", "+method+")\nRETURN\n")
			if metadataDivisionByZero(result.Candidates) {
				t.Fatalf("missing resource evaluated an unreachable argument: %#v", result.Candidates)
			}
		})
	}
}

func TestDeclarationMetadataChecksReachableResourceArguments(t *testing.T) {
	result := analyzeMetadataDefault(t, "emuera-em", "@MAIN\n#DIM USER_N = GETNUM(ITEMPRICE, \"KEY\", XML_GET(\"<root/>\", TOSTR(1/0)))\nRETURN\n")
	if !metadataDivisionByZero(result.Candidates) {
		t.Fatalf("reachable resource argument was not checked: %#v", result.Candidates)
	}
}

func TestDeclarationMetadataSkipsXMLSetArgumentsAfterMissingLookup(t *testing.T) {
	result := analyzeMetadataDefault(t, "emuera-em", "@MAIN\n#DIM USER_N = GETNUM(ITEMPRICE, \"KEY\", XML_SET(0, \"/root\", \"x\", 1/0))\nRETURN\n")
	if metadataDivisionByZero(result.Candidates) {
		t.Fatalf("missing XML resource evaluated a skipped flag: %#v", result.Candidates)
	}
}
