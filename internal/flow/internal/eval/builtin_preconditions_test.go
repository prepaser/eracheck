package eval

import (
	"math"
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func preconditionFlowState(values flowvalue.Env) flowstate.Reader {
	return MapStateView{Values: values}
}

func preconditionFlowEMState() flowstate.Reader {
	return preconditionFlowState(flowvalue.Env{flowvalue.AbstractEmueraEMProfileFact: flowvalue.Constant(1)})
}

func TestBuiltinPreconditionsFlow(t *testing.T) {
	tests := []struct {
		name    string
		builtin string
		args    []flowvalue.Value
		want    bool
	}{
		{"GCREATE dimensions", "GCREATE", []flowvalue.Value{flowvalue.Constant(0), flowvalue.Constant(0), flowvalue.Constant(1)}, true},
		{"GCREATE valid", "GCREATE", []flowvalue.Value{flowvalue.Constant(0), flowvalue.Constant(1), flowvalue.Constant(8192)}, false},
		{"POWER signed maximum", "POWER", []flowvalue.Value{flowvalue.Constant(flowir.IntMax()), flowvalue.Constant(1)}, true},
		{"rect zero", "GFILLRECTANGLE", []flowvalue.Value{flowvalue.Constant(0), flowvalue.Constant(0), flowvalue.Constant(0), flowvalue.Constant(0), flowvalue.Constant(1)}, true},
		{"dash enum", "GDASHSTYLE", []flowvalue.Value{flowvalue.Constant(0), flowvalue.Constant(6), flowvalue.Constant(0)}, true},
		{"dash cap one", "GDASHSTYLE", []flowvalue.Value{flowvalue.Constant(0), flowvalue.Constant(0), flowvalue.Constant(1)}, true},
		{"dash cap triangle", "GDASHSTYLE", []flowvalue.Value{flowvalue.Constant(0), flowvalue.Constant(0), flowvalue.Constant(3)}, false},
		{"font size", "GGETTEXTSIZE", []flowvalue.Value{flowvalue.StringConstant("x"), flowvalue.StringConstant("font"), flowvalue.Constant(0)}, true},
		{"datatable type needs column evidence", "DT_COLUMN_ADD", []flowvalue.Value{flowvalue.StringConstant("table"), flowvalue.StringConstant("column"), flowvalue.Constant(6)}, false},
		{"HTML width", "HTML_STRINGLINES", []flowvalue.Value{flowvalue.StringConstant("x"), flowvalue.Constant(0)}, true},
		{"HTML empty early return", "HTML_STRINGLINES", []flowvalue.Value{flowvalue.StringConstant(""), flowvalue.Constant(0)}, false},
		{"HTML line break", "HTML_STRINGLINES", []flowvalue.Value{flowvalue.StringConstant("<br>"), flowvalue.Constant(0)}, false},
		{"HTML empty style", "HTML_STRINGLINES", []flowvalue.Value{flowvalue.StringConstant("<b></b>"), flowvalue.Constant(-1)}, false},
		{"HTML unknown content", "HTML_STRINGLINES", []flowvalue.Value{flowvalue.Unknown(), flowvalue.Constant(0)}, false},
		{"unknown is safe", "GCREATE", []flowvalue.Value{flowvalue.Constant(0), flowvalue.Unknown(), flowvalue.Constant(1)}, false},
		{"display line negative", "GETDISPLAYLINE", []flowvalue.Value{flowvalue.Constant(-1)}, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var state flowstate.Reader
			if test.builtin == "GDASHSTYLE" || test.builtin == "GGETTEXTSIZE" || test.builtin == "DT_COLUMN_ADD" || test.builtin == "HTML_STRINGLINES" || test.builtin == "GETDISPLAYLINE" {
				state = preconditionFlowEMState()
			}
			if got := definitelyInvalidBuiltinCall(test.builtin, test.args, state); got != test.want {
				t.Fatalf("definitelyInvalidBuiltinCall = %v, want %v", got, test.want)
			}
		})
	}
}

func TestSpriteRectanglePreconditionsFlow(t *testing.T) {
	args := []flowvalue.Value{flowvalue.StringConstant("s"), flowvalue.Constant(0), flowvalue.Constant(8192), flowvalue.Constant(0), flowvalue.Constant(1), flowvalue.Constant(1)}
	if !definitelyInvalidBuiltinCall("SPRITECREATE", args, preconditionFlowEMState()) {
		t.Fatal("EMUERA-EM sprite rectangle outside image was accepted")
	}
	args[2], args[4] = flowvalue.Constant(8191), flowvalue.Constant(2)
	if definitelyInvalidBuiltinCall("SPRITECREATE", args, preconditionFlowEMState()) {
		t.Fatal("EMUERA-EM accepted boundary crossing as invalid")
	}
	if !definitelyInvalidBuiltinCall("SPRITECREATE", args, preconditionFlowState(flowvalue.Env{flowvalue.AbstractEmuera1824ProfileFact: flowvalue.Constant(1)})) {
		t.Fatal("EMUERA-1824 sprite rectangle boundary was accepted")
	}
}

func TestBuiltinPreconditionsFlowRespectResourceReturns(t *testing.T) {
	created := preconditionFlowState(flowvalue.Env{
		"$STATE:GRAPHICS:0": flowvalue.Constant(1),
		"$STATE:SPRITE:X":   flowvalue.Constant(1),
	})
	if definitelyInvalidBuiltinCall("GCREATE", []flowvalue.Value{flowvalue.Constant(0), flowvalue.Constant(0), flowvalue.Constant(0)}, created) {
		t.Fatal("existing graphics should return before dimensions")
	}
	if definitelyInvalidBuiltinCall("GDRAWSPRITE", []flowvalue.Value{flowvalue.Constant(0), flowvalue.StringConstant("X"), flowvalue.Constant(0), flowvalue.Constant(0), flowvalue.Constant(1), flowvalue.Constant(1)}, created) {
		t.Fatal("valid resources do not make a bad rectangle an invalid call here")
	}

	absent := preconditionFlowState(flowvalue.Env{
		"$STATE:SPRITE:X":   flowvalue.Constant(1),
		"$STATE:GRAPHICS:0": flowvalue.Constant(0),
	})
	if definitelyInvalidBuiltinCall("GDRAWSPRITE", []flowvalue.Value{flowvalue.Constant(0), flowvalue.StringConstant("X"), flowvalue.Constant(0), flowvalue.Constant(0)}, absent) {
		t.Fatal("missing graphics should return before point arguments")
	}
	if definitelyInvalidBuiltinCall("SPRITECREATE", []flowvalue.Value{flowvalue.StringConstant("X"), flowvalue.Constant(0), flowvalue.Constant(0), flowvalue.Constant(0), flowvalue.Constant(0), flowvalue.Constant(0)}, absent) {
		t.Fatal("missing source graphics should return before rectangle arguments")
	}
}

func TestGraphicsPreconditionsFlowRespectEagerOrder(t *testing.T) {
	validDraw := []flowvalue.Value{flowvalue.Constant(0), flowvalue.Constant(0), flowvalue.Constant(0), flowvalue.Constant(0), flowvalue.Constant(1), flowvalue.Constant(1), flowvalue.Constant(0), flowvalue.Constant(0), flowvalue.Constant(1), flowvalue.Constant(1)}
	missing := preconditionFlowState(flowvalue.Env{"$STATE:GRAPHICS:0": flowvalue.Constant(0)})
	if !definitelyInvalidBuiltinCall("GDRAWG", append([]flowvalue.Value{flowvalue.Constant(-1)}, validDraw[1:]...), missing) {
		t.Fatal("invalid destination ID was bypassed by missing-resource return")
	}
	if definitelyInvalidBuiltinCall("GDRAWG", append([]flowvalue.Value{flowvalue.Constant(0), flowvalue.Constant(-1)}, validDraw[2:]...), missing) {
		t.Fatal("source ID was read after missing destination")
	}
	present := preconditionFlowState(flowvalue.Env{"$STATE:GRAPHICS:0": flowvalue.Constant(1)})
	if !definitelyInvalidBuiltinCall("GDRAWG", append([]flowvalue.Value{flowvalue.Constant(0), flowvalue.Constant(-1)}, validDraw[2:]...), present) {
		t.Fatal("invalid source ID was ignored for an existing destination")
	}
	if definitelyInvalidBuiltinCall("SPRITECREATE", []flowvalue.Value{flowvalue.StringConstant(""), flowvalue.Constant(-1)}, nil) {
		t.Fatal("empty sprite name did not return before source ID")
	}
	for _, test := range []struct {
		name string
		args []flowvalue.Value
	}{
		{"SPRITEANIMECREATE", []flowvalue.Value{flowvalue.StringConstant(""), flowvalue.Constant(0), flowvalue.Constant(0)}},
		{"SPRITEANIMEADDFRAME", []flowvalue.Value{flowvalue.StringConstant(""), flowvalue.Constant(-1), flowvalue.Constant(0), flowvalue.Constant(0), flowvalue.Constant(0), flowvalue.Constant(0), flowvalue.Constant(0), flowvalue.Constant(0)}},
		{"CBGSETSPRITE", []flowvalue.Value{flowvalue.StringConstant(""), flowvalue.Constant(0), flowvalue.Constant(-1), flowvalue.Constant(-1)}},
		{"GDRAWSPRITE", []flowvalue.Value{flowvalue.Constant(0), flowvalue.StringConstant(""), flowvalue.Constant(0), flowvalue.Constant(0), flowvalue.Constant(0), flowvalue.Constant(0)}},
	} {
		if definitelyInvalidBuiltinCall(test.name, test.args, nil) {
			t.Fatalf("%s empty name did not return before later arguments", test.name)
		}
	}
	if definitelyInvalidBuiltinCall("CBGSETG", []flowvalue.Value{flowvalue.Constant(0), flowvalue.Constant(0), flowvalue.Constant(0), flowvalue.Constant(0)}, missing) {
		t.Fatal("CBGSETG coordinates were read after missing graphics")
	}
	if !definitelyInvalidBuiltinCall("CBGSETG", []flowvalue.Value{flowvalue.Constant(0), flowvalue.Constant(math.MaxInt32 + 1), flowvalue.Constant(0), flowvalue.Constant(0)}, preconditionFlowState(flowvalue.Env{"$STATE:GRAPHICS:0": flowvalue.Constant(1)})) {
		t.Fatal("invalid CBGSETG coordinates were ignored")
	}
	if !definitelyInvalidBuiltinCall("CBGSETSPRITE", []flowvalue.Value{flowvalue.StringConstant("s"), flowvalue.Constant(math.MaxInt32 + 1), flowvalue.Constant(0), flowvalue.Constant(0)}, preconditionFlowState(flowvalue.Env{"$STATE:SPRITE:S": flowvalue.Constant(1)})) {
		t.Fatal("invalid CBGSETSPRITE coordinates were ignored")
	}
}

func TestXMLPreconditionsFlowRespectResourceReturns(t *testing.T) {
	state := preconditionFlowEMState()
	if !definitelyInvalidBuiltinCall("XML_DOCUMENT", []flowvalue.Value{flowvalue.Constant(1), flowvalue.StringConstant("<")}, state) {
		t.Fatal("malformed XML document was not rejected")
	}
	if !definitelyInvalidBuiltinCall("XML_SET", []flowvalue.Value{flowvalue.Constant(1), flowvalue.StringConstant("/["), flowvalue.StringConstant("x")}, state) {
		t.Fatal("malformed XPath was not rejected")
	}

	if definitelyInvalidBuiltinCall("XML_DOCUMENT", []flowvalue.Value{flowvalue.Constant(1), flowvalue.StringConstant("<")}, preconditionFlowState(flowvalue.Env{
		flowvalue.AbstractEmueraEMProfileFact: flowvalue.Constant(1),
		"$STATE:XML:1":                        flowvalue.Constant(1),
	})) {
		t.Fatal("existing XML document did not bypass parsing")
	}
	if definitelyInvalidBuiltinCall("XML_SET", []flowvalue.Value{flowvalue.Constant(1), flowvalue.StringConstant("/["), flowvalue.StringConstant("x")}, preconditionFlowState(flowvalue.Env{
		flowvalue.AbstractEmueraEMProfileFact: flowvalue.Constant(1),
		"$STATE:XML:1":                        flowvalue.Constant(0),
	})) {
		t.Fatal("missing XML document did not bypass XPath evaluation")
	}
	if !definitelyInvalidBuiltinCall("XML_SET", []flowvalue.Value{flowvalue.StringConstant("<d/>"), flowvalue.StringConstant("/["), flowvalue.StringConstant("x")}, preconditionFlowEMState()) {
		t.Fatal("inline XML document incorrectly bypassed XPath validation")
	}
}

func TestBuiltinPreconditionsFlowMatrixEvidence(t *testing.T) {
	args := []flowvalue.Value{
		flowvalue.Constant(0), flowvalue.Constant(0), flowvalue.Constant(0), flowvalue.Constant(1), flowvalue.Constant(1),
		flowvalue.Constant(1), flowvalue.Constant(0), flowvalue.Constant(1), flowvalue.Constant(1), flowvalue.Constant(1), flowvalue.Unknown(),
	}
	if definitelyInvalidBuiltinCallWithMatrix("GDRAWG", args, nil, func(int) (bool, bool) { return false, false }) {
		t.Fatal("unknown matrix declaration must be ignored")
	}
	if !definitelyInvalidBuiltinCallWithMatrix("GDRAWG", args, nil, func(int) (bool, bool) { return false, true }) {
		t.Fatal("known undersized matrix must be rejected")
	}
}

func TestHTMLStringLinesWidthUsesRuntimeFontSize(t *testing.T) {
	args := []flowvalue.Value{flowvalue.StringConstant("x"), flowvalue.Constant(-100000000)}
	if definitelyInvalidBuiltinCallWithMatrix("HTML_STRINGLINES", args, preconditionFlowEMState(), nil, 24) {
		t.Fatal("overflowed width was rejected with font size 24")
	}
	if !definitelyInvalidBuiltinCallWithMatrix("HTML_STRINGLINES", args, preconditionFlowEMState(), nil, 18) {
		t.Fatal("negative width was accepted with font size 18")
	}
	if definitelyInvalidBuiltinCallWithMatrix("HTML_STRINGLINES", args, preconditionFlowEMState(), nil, -1) {
		t.Fatal("unknown font size rejected an overflow-sensitive width")
	}
	if !definitelyInvalidBuiltinCallWithMatrix("HTML_STRINGLINES", []flowvalue.Value{flowvalue.StringConstant("x"), flowvalue.Constant(-1)}, preconditionFlowEMState(), nil, -1) {
		t.Fatal("unknown font size missed the universally negative width")
	}
}
