package integration

import (
	"strings"
	"testing"
)

func TestNestedForAuthenticatesOuterCounter(t *testing.T) {
	for _, test := range []struct {
		name, inner, body string
		proven            bool
	}{
		{"literal inner", "FOR USER_J, 0, 3", "PRINTL inner", true},
		{"pure call", "FOR USER_J, 0, 3", "CALL TOUCH", true},
		{"outer write", "FOR USER_J, 0, 3", "USER_I = -1", false},
		{"dynamic bound", "FOR USER_J, 0, ARG", "PRINTL inner", false},
		{"reused counter", "FOR USER_I, 0, 3", "PRINTL inner", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := "@TOUCH\nRETURN\n@MAIN(ARG)\n#DIM USER_I\n#DIM USER_J\nFOR USER_I, 0, 10\n" + test.inner + "\n" + test.body + "\nNEXT\nIF USER_I < 0\nPRINTL impossible\nENDIF\nNEXT\n"
			result, audit := analyzeAllAudits(t, source)
			assertNoUnexpectedErrors(t, result)
			line := strings.Count(source[:strings.Index(source, "IF USER_I < 0")], "\n") + 1
			if got := summaryHasProvenFalseCondition(result, line); got != test.proven {
				t.Fatalf("outer range proof=%v want=%v: %+v; outcomes=%+v lineage=%+v", got, test.proven, result.Diagnostics, audit.ProofOutcomes, audit.LineageSuppressions)
			}
		})
	}
}

func TestNestedForRejectsSkippedEnclosingHeader(t *testing.T) {
	source := "@MAIN(ARG)\n#DIM USER_I\n#DIM USER_J\nUSER_I = ARG\nSIF ARG\nGOTO INSIDE\nFOR USER_I, 0, 10\n$INSIDE\nFOR USER_J, 0, 3\nPRINTL inner\nNEXT\nIF USER_I < 0\nPRINTL maybe\nENDIF\nNEXT\n"
	result, _ := analyzeAllAudits(t, source)
	assertNoUnexpectedErrors(t, result)
	if era200Lines(result)[12] {
		t.Fatalf("sliced loop witness lost the skipped-header edge: %+v", result.Diagnostics)
	}
}
