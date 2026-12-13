package proof

import (
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	"github.com/prepaser/eracheck/internal/model"
)

func TestComparisonCaseRangesHandleBothIntegerExtremes(t *testing.T) {
	arena := flowir.NewExprArena()
	for _, test := range []struct {
		op    string
		value int
		min   int
		max   int
	}{
		{"<", flowir.IntMin(), 1, 0},
		{">", flowir.IntMax(), 1, 0},
		{"!=", flowir.IntMin(), flowir.IntMin() + 1, flowir.IntMax()},
		{"!=", flowir.IntMax(), flowir.IntMin(), flowir.IntMax() - 1},
	} {
		id := arena.Add(model.ExprNode{Kind: model.ExprInteger, Data: uint64(int64(test.value))})
		clause := flowir.CaseClauseIR{
			Comparison: true, Operator: test.op,
			Values: []flowir.OperandIR{{Arena: arena, Expression: id, Parsed: true}},
		}
		got, ok := comparisonCaseRanges(clause)
		if !ok || len(got) != 1 || got[0].Min != test.min || got[0].Max != test.max {
			t.Fatalf("%s %d = %#v, %t; want %d..%d", test.op, test.value, got, ok, test.min, test.max)
		}
	}
}
