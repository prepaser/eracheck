package proof

import (
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestAbstractCaseIntervalMatchingIsSound(t *testing.T) {
	cases := []struct {
		line  string
		match func(int) bool
	}{
		{"CASE -1 TO 1", func(value int) bool { return value >= -1 && value <= 1 }},
		{"CASE -2, 0, 2", func(value int) bool { return value == -2 || value == 0 || value == 2 }},
		{"CASE IS < 1", func(value int) bool { return value < 1 }},
		{"CASE IS >= -1", func(value int) bool { return value >= -1 }},
		{"CASE IS != 0", func(value int) bool { return value != 0 }},
	}
	for _, test := range cases {
		clauses := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement(test.line)).CachedCaseClauses()
		for low := -3; low <= 3; low++ {
			for high := low; high <= 3; high++ {
				matches, known := caseCanMatchInterval(clauses, flowvalue.Interval(low, high))
				actual := false
				for value := low; value <= high; value++ {
					actual = actual || test.match(value)
				}
				if !known || matches != actual {
					t.Fatalf("%q with %d..%d: matches=%t known=%t actual=%t", test.line, low, high, matches, known, actual)
				}
			}
		}
	}
}
