package eval

import "testing"

func TestDataTableInvalidTypeKeepsEarlyReturnResults(t *testing.T) {
	operand := newOperandIR(`DT_COLUMN_ADD("table", "column", 6)`)
	got := EvalAbstractReaderID(operand.Arena, operand.Expression, MapStateView{Values: abstractEnv{abstractEmueraEMProfileFact: constant(1)}})
	if got != interval(-1, 1) {
		t.Fatalf("conditional type failure discarded early-return results: %+v", got)
	}
}
