package integration

import (
	"testing"
)

func TestForRangeProofUsesInitializedCounterBounds(t *testing.T) {
	for _, test := range []struct {
		name, source string
		want         bool
	}{
		{"end", "@MAIN\n#DIM USER_I\n#DIM USER_A, 3\nFOR USER_I, 1, USER_I + 3\nUSER_A:USER_I = 0\nNEXT\n", true},
		{"step", "@MAIN\n#DIM USER_I\n#DIM USER_A, 3\nFOR USER_I, 0, 4, USER_I + 1\nUSER_A:USER_I = 0\nNEXT\n", true},
		{"safe", "@MAIN\n#DIM USER_I\n#DIM USER_A, 3\nFOR USER_I, 0, USER_I + 2, USER_I + 1\nUSER_A:USER_I = 0\nNEXT\n", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			result, _ := analyzeAllAudits(t, test.source)
			assertNoUnexpectedErrors(t, result)
			got := hasDiagnostic(result, "ERA164", 5)
			if got != test.want {
				t.Fatalf("ERA164 = %v, want %v: %#v", got, test.want, result.Diagnostics)
			}
		})
	}
}

func TestForRangeProofAcceptsZeroElementCounter(t *testing.T) {
	result, _ := analyzeAllAudits(t, "@MAIN\n#DIM USER_I, 3\n#DIM USER_A, 3\nFOR USER_I:0, 0, 4\nUSER_A:USER_I = 0\nNEXT\n")
	assertNoUnexpectedErrors(t, result)
	if !hasDiagnostic(result, "ERA164", 5) {
		t.Fatalf("indexed counter did not produce ERA164: %#v", result.Diagnostics)
	}
}

func TestForRangeProofKeepsNonzeroElementCounterDistinct(t *testing.T) {
	result, _ := analyzeAllAudits(t, "@MAIN\n#DIM USER_I, 3\n#DIM USER_A, 3\nFOR USER_I:1, 0, 4\nUSER_A:USER_I = 0\nNEXT\n")
	assertNoUnexpectedErrors(t, result)
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA164" {
			t.Fatalf("nonzero element counter was treated as bare counter: %#v", result.Diagnostics)
		}
	}
}
