package integration

import "testing"

func TestOrderedCaseMutationState(t *testing.T) {
	lines := []oracleLine{
		{"", "@MAIN"}, {"", "#DIM USER_J"},
		{"", "SKIPDISP 0"}, {"", "USER_J=0"},
		{"", "SELECTCASE 0"}, {"", "CASE 0, USER_J++"},
		{"", "PRINTL matched"}, {"", "CASEELSE"}, {"", "PRINTL other"}, {"", "ENDSELECT"},
		{"tail", "PRINTV 1/USER_J"}, {"", "RETURN"},
	}
	executionOracleCheckMode(t, lines, "common", false, false, "NO", []oracleDiagnostic{{"tail", "ERA146"}})
}
