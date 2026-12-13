package proof

import (
	"strconv"
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func TestForValueRangeRejectsArithmeticOverflow(t *testing.T) {
	minValue, maxValue := flowir.IntMin(), flowir.IntMax()
	for _, operands := range [][]string{
		{"I", strconv.Itoa(minValue), strconv.Itoa(maxValue), "1"},
		{"I", strconv.Itoa(maxValue), strconv.Itoa(minValue), "-1"},
		{"I", "1", strconv.Itoa(minValue), strconv.Itoa(minValue)},
	} {
		source := "FOR " + operands[0] + ", " + operands[1] + ", " + operands[2]
		if len(operands) > 3 {
			source += ", " + operands[3]
		}
		ir := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement(source))
		if _, _, ok := ForValueRange(ir.CachedOperands(), nil); ok {
			t.Fatalf("overflowing FOR range was certified: %v", operands)
		}
	}
}

func TestForValueRangeKeepsCheckedBounds(t *testing.T) {
	for _, test := range []struct {
		operands []string
		values   []int
	}{
		{[]string{"I", "0", "5", "2"}, []int{0, 2, 4}},
		{[]string{"I", "5", "0", "-2"}, []int{5, 3, 1}},
	} {
		source := "FOR " + test.operands[0] + ", " + test.operands[1] + ", " + test.operands[2] + ", " + test.operands[3]
		ir := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement(source))
		_, bounds, ok := ForValueRange(ir.CachedOperands(), nil)
		if !ok || bounds.Min > bounds.Max {
			t.Fatalf("valid FOR range rejected: %v -> %#v, %t", test.operands, bounds, ok)
		}
		for _, value := range test.values {
			if value < bounds.Min || value > bounds.Max {
				t.Fatalf("FOR range %v excludes iteration %d: %#v", test.operands, value, bounds)
			}
		}
	}
}
