package cfg

import (
	"testing"

	"github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func TestLiteralCaseMatchRequiresEveryClauseConstructible(t *testing.T) {
	operand := func(source string) ir.OperandIR { return ir.NewOperandIRIn(nil, source) }
	clauses := []ir.CaseClauseIR{
		{Raw: "1", Values: []ir.OperandIR{operand("1")}},
		{Raw: "USER_N", Values: []ir.OperandIR{operand("USER_N")}},
	}
	if match, known := CaseClausesMatch(clauses, 1); match || known {
		t.Fatalf("later unknown clause: match %t, known %t", match, known)
	}
	clauses[1] = ir.CaseClauseIR{Raw: "2 TO 4", Values: []ir.OperandIR{operand("2"), operand("4")}}
	for _, test := range []struct {
		selected int
		match    bool
	}{
		{1, true}, {2, true}, {4, true}, {5, false},
	} {
		match, known := CaseClausesMatch(clauses, test.selected)
		if !known || match != test.match {
			t.Errorf("selected %d: match %t, known %t", test.selected, match, known)
		}
	}
}
