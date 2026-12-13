package eval

import "testing"

func TestXMLGetReplaysReachedArgumentIncrement(t *testing.T) {
	operand := newOperandIR(`XML_GET("<root/>", "/missing", ++USER_I)`)
	values := abstractEnv{"USER_I": constant(0), abstractEmueraEMProfileFact: constant(1)}
	evalAbstractMutableID(operand.Arena, operand.Expression, MapStateView{Values: values})
	if got := values["USER_I"]; !got.IsConstant() || got.Min != 1 {
		t.Fatalf("reached argument was not replayed: %+v", got)
	}
}
