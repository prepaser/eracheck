package ir

import (
	"strings"
	"testing"
)

func TestLegacyAssignmentIRUsesAssignmentOperator(t *testing.T) {
	for _, test := range []struct {
		source, target, operator, value string
	}{
		{" VALUE <<= 2", "VALUE", "<<=", "2"},
		{"VALUE >>= 1", "VALUE", ">>=", "1"},
		{"VALUE += 1", "VALUE", "+=", "1"},
		{"ARRAY:INDEX <<= 2", "ARRAY:INDEX", "<<=", "2"},
		{"TEXT '= \"hello\"", "TEXT", "'=", "\"hello\""},
	} {
		t.Run(test.source, func(t *testing.T) {
			statement := NewStatementIR(Location{}, ParseStatement(test.source))
			assignment, ok := statement.CachedAssignment()
			if !ok || strings.TrimSpace(assignment.Target.Source()) != test.target || assignment.Operator != test.operator || strings.TrimSpace(assignment.Value.Source()) != test.value {
				t.Fatalf("assignment = %#v, target=%q value=%q", assignment, assignment.Target.Source(), assignment.Value.Source())
			}
		})
	}
}
