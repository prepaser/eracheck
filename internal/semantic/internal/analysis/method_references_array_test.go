package analysis

import "testing"

func TestArrayReferenceRanksIncludeFixedElements(t *testing.T) {
	result := analyzeFormalBindingFiles(t, map[string]string{
		"main.erb": `@MAIN
#DIM N
#DIM USER_ARR, 2, 2
#DIMS USER_TEXT, 2, 2
N = MAXARRAY(USER_ARR:0)
N = MINARRAY(USER_ARR:0)
N = MATCH(USER_ARR:0, 0)
N = FINDELEMENT(USER_ARR:0, 0)
N = FINDLASTELEMENT(USER_ARR:0, 0)
N = INRANGEARRAY(USER_ARR:0, 0, 0)
N = XML_GET("<x/>", "/x", USER_TEXT:0, 0)
RETURN
`,
	}, "emuera-em")
	if got := arrayContractDiagnostics(result); len(got) != 7 {
		t.Fatalf("fixed elements accepted as one-dimensional references: %#v", got)
	}
}

func TestArrayReferenceConstnessFollowsNativeOverloads(t *testing.T) {
	result := analyzeFormalBindingFiles(t, map[string]string{
		"main.erb": `@MAIN
#DIM N
#DIM CONST USER_CONST, 2 = 1, 2
#DIMS CONST USER_TEXT, 2 = "a", "b"
N = SUMARRAY(USER_CONST)
N = SUMARRAY(ITEMPRICE)
N = REGEXPMATCH("x", "x", USER_CONST, USER_TEXT)
N = XML_GET("<x/>", "/x", USER_TEXT)
RETURN
`,
	}, "emuera-em")
	if got := arrayContractDiagnostics(result); len(got) != 5 {
		t.Fatalf("const references accepted by native non-const overloads: %#v", got)
	}
}

func TestArrayMSortExUsesUnderlyingNamedArrayAndShortCircuitsZeroLength(t *testing.T) {
	invalid := analyzeFormalBindingFiles(t, map[string]string{
		"main.erb": `@MAIN
#DIM N
#DIM USER_ARR, 2, 2
#DIMS USER_KEYS
N = ARRAYMSORTEX("USER_ARR:0", USER_KEYS)
RETURN
`,
	}, "emuera-em")
	if got := arrayContractDiagnostics(invalid); len(got) != 1 {
		t.Fatalf("indexed two-dimensional key array accepted: %#v", got)
	}

	valid := analyzeFormalBindingFiles(t, map[string]string{
		"main.erb": `@MAIN
#DIM N
#DIM CONST USER_CONST, 2 = 1, 2
#DIMS USER_KEYS
N = ARRAYMSORTEX("USER_CONST", USER_KEYS, 1, 0)
RETURN
`,
	}, "emuera-em")
	if got := arrayContractDiagnostics(valid); len(got) != 0 {
		t.Fatalf("zero fixed length did not short-circuit named target validation: %#v", got)
	}
}
