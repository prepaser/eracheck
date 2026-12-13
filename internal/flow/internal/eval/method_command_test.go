package eval

import (
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"testing"
)

func TestMethodCommandResultTransfer(t *testing.T) {
	for _, tc := range []struct {
		source, name string
		want         flowvalue.Value
	}{
		{"ABS 0", "RESULT", flowvalue.Constant(0)},
		{"ABS 1", "RESULT", flowvalue.Constant(1)},
		{"TOSTR 1", "RESULTS", flowvalue.StringConstant("1")},
	} {
		state := flowvalue.Env{"RESULT": flowvalue.Constant(7), "RESULTS": flowvalue.StringConstant("old"), flowvalue.AbstractEmueraEMProfileFact: flowvalue.Constant(1)}
		ir := newStatementIR(location{}, parseStatement(tc.source))
		if !TransferBuiltinAbstractStateIR(ir, MapStateView{Values: state}) {
			t.Fatalf("%s not handled", tc.source)
		}
		if !flowvalue.SameProofValue(state[tc.name], tc.want) {
			t.Errorf("%s: got %+v want %+v", tc.source, state[tc.name], tc.want)
		}
	}
}
