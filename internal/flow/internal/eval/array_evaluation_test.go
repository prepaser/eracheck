package eval

import (
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func TestEvaluatedArrayVisitorHonorsArgumentPolicy(t *testing.T) {
	state := MapStateView{Values: abstractEnv{"I": constant(3)}}
	for _, test := range []struct {
		source string
		want   int
	}{
		{`DT_COLUMN_EXIST("missing", A:I)`, 1},
		{`DT_COLUMN_EXIST("missing", A:I, 1 / I)`, 1},
	} {
		operand := newOperandIR(test.source)
		parts := operand.Arena.ArgSpan(operand.Arena.NodeAt(operand.Expression).Left, operand.Arena.NodeAt(operand.Expression).Count)
		operands := make([]flowir.OperandIR, len(parts))
		for i, id := range parts {
			operands[i] = flowir.OperandIR{Arena: operand.Arena, Expression: id, Parsed: true}
		}
		got := len(GuardedStatementOperands("DT_COLUMN_EXIST", operands, Context{Reader: state}))
		if got != test.want {
			t.Errorf("%s: evaluated operands=%d, want %d", test.source, got, test.want)
		}
	}
}
