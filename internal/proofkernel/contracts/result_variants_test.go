package contracts

import (
	"math"
	"testing"
)

func TestDataTableRowSetResultByArity(t *testing.T) {
	for _, test := range []struct{ arity, minimum int }{{2, -2}, {4, -2}, {5, math.MinInt}, {6, -2}} {
		contract, ok := VerifierContractForCall("DT_ROW_SET", VerifierMethodKind, EngineEmueraEM, test.arity)
		if !ok || contract.Minimum != test.minimum || contract.Maximum != math.MaxInt {
			t.Errorf("arity %d: got %+v, %v", test.arity, contract, ok)
		}
	}
}
