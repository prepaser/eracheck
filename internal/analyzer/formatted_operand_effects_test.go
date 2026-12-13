package analyzer

import "testing"

func TestFormattedPrintLineDoesNotRepeatMutations(t *testing.T) {
	source := "@MAIN\n#DIM USER_X\nUSER_X = 0\n" + `PRINTSL @"{++USER_X}"` + "\nPRINTV 1/(USER_X-2)\nRETURN\n"
	result := analyzeFixture(t, map[string]string{"main.erb": source}, Options{Engine: "emuera-em", Proofs: true})
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Severity == Error {
			t.Fatalf("formatted expression replayed a mutation: %+v", result.Diagnostics)
		}
	}
}

func TestRawOutputDoesNotEvaluateFormattedLookingText(t *testing.T) {
	source := "@MAIN\n#DIM USER_X\nUSER_X = 0\n" + `PRINTL @"{++USER_X}"` + "\nPRINTV 1/(USER_X-1)\nRETURN\n"
	result := analyzeFixture(t, map[string]string{"main.erb": source}, Options{Engine: "emuera-em", Proofs: true})
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Severity == Error {
			t.Fatalf("raw output changed variable state: %+v", result.Diagnostics)
		}
	}
}

func TestConditionalFormattedPrintDoesNotCertifyMutatedState(t *testing.T) {
	files := map[string]string{
		"global.erh": "#DIM USER_X\n",
		"main.erb":   "@MAIN(ARGS)\nUSER_X = 0\n" + `PRINTS @"\@TOINT(ARGS)?{CHANGE()}#ok\@"` + "\nIF USER_X == 0\nPRINTL unchanged\nENDIF\nRETURN\n@CHANGE\n#FUNCTION\nUSER_X = 1\nRETURNF 0\n",
	}
	result := analyzeFixture(t, files, Options{Engine: "emuera-em", Proofs: true})
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" && diagnostic.Line == 4 || diagnostic.Severity == Error {
			t.Fatalf("conditional formatted call published stale state: %+v", result.Diagnostics)
		}
	}
}

func TestUnselectedFormattedUnarySyntaxIsChecked(t *testing.T) {
	source := `@MAIN
#DIM USER_X
#DIMS USER_S
PRINTS @"\@0?{-+USER_X}#ok\@"
PRINTS @"\@0?{-(+USER_X)}#ok\@"
USER_S = \@0?{-+USER_X}#ok\@
PRINTL \@0?{-+USER_X}#ok\@
RETURN
`
	result := analyzeFixture(t, map[string]string{"main.erb": source}, Options{Engine: "emuera-em"})
	counts := map[int]int{}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA159" {
			counts[diagnostic.Line]++
		}
	}
	if len(counts) != 2 || counts[4] != 1 || counts[6] != 1 {
		t.Fatalf("formatted syntax diagnostics = %v: %+v", counts, result.Diagnostics)
	}
}
