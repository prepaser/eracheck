package engine

import "testing"

func TestSummaryOperationFaultChecksAssignmentTargetIndex(t *testing.T) {
	for _, test := range []struct {
		source string
		want   bool
	}{
		{source: "VALUES:(1 / 0) = 7", want: true},
		{source: "VALUES:(0 && (1 / 0)) = 7", want: false},
		{source: "VALUES:(ARG && (1 / 0)) = 7", want: false},
		{source: "VALUES:(GCLEAR(-1, 1 / 0)) = 7", want: false},
		{source: "VALUES:(GCLEAR(0, 1 / 0)) = 7", want: true},
	} {
		t.Run(test.source, func(t *testing.T) {
			assignment, ok := compileSummarySourceAssignment(test.source, newSummaryExpressionCache())
			if !ok || !assignment.valid {
				t.Fatalf("assignment did not parse: %#v", assignment)
			}
			op := summaryOperation{
				source: test.source,
				assignment: summaryAssignmentOp{
					target: assignment.target.expression,
					value:  assignment.value,
					valid:  assignment.valid,
				},
			}
			if got := summaryOperationFault(op, nil, SummaryFunction{}, nil); got != test.want {
				t.Fatalf("summary operation fault = %v, want %v", got, test.want)
			}
		})
	}
}
