package expr

import (
	"math"
	"testing"
)

func legacyDefinitelyInvalidBuiltinCall(name string, args []Value, profile EngineProfile) bool {
	return definitelyInvalidBuiltinCallWithState(name, args, profile, nil, nil)
}

func TestBuiltinPreconditionsKernel(t *testing.T) {
	tests := []struct {
		name, builtin string
		args          []Value
		profile       EngineProfile
		want          bool
	}{
		{"GCREATE dimensions", "GCREATE", []Value{Constant(0), Constant(0), Constant(1)}, EngineCommon, true},
		{"GCREATE valid", "GCREATE", []Value{Constant(0), Constant(1), Constant(8192)}, EngineCommon, false},
		{"POWER signed maximum", "POWER", []Value{Constant(maxInt()), Constant(1)}, EngineCommon, true},
		{"rect zero", "GFILLRECTANGLE", []Value{Constant(0), Constant(0), Constant(0), Constant(0), Constant(1)}, EngineCommon, true},
		{"dash enum", "GDASHSTYLE", []Value{Constant(0), Constant(6), Constant(0)}, EngineEmueraEM, true},
		{"dash cap one", "GDASHSTYLE", []Value{Constant(0), Constant(0), Constant(1)}, EngineEmueraEM, true},
		{"dash cap triangle", "GDASHSTYLE", []Value{Constant(0), Constant(0), Constant(3)}, EngineEmueraEM, false},
		{"font size", "GGETTEXTSIZE", []Value{String("x"), String("font"), Constant(0)}, EngineEmueraEM, true},
		{"datatable type needs column evidence", "DT_COLUMN_ADD", []Value{String("table"), String("column"), Constant(6)}, EngineEmueraEM, false},
		{"HTML empty early return", "HTML_STRINGLINES", []Value{String(""), Constant(0)}, EngineEmueraEM, false},
		{"HTML line break", "HTML_STRINGLINES", []Value{String("<br>"), Constant(0)}, EngineEmueraEM, false},
		{"HTML empty style", "HTML_STRINGLINES", []Value{String("<b></b>"), Constant(-1)}, EngineEmueraEM, false},
		{"HTML unknown content", "HTML_STRINGLINES", []Value{Unknown(), Constant(0)}, EngineEmueraEM, false},
		{"datatable unavailable", "DT_COLUMN_ADD", []Value{String("table"), String("column"), Constant(6)}, EngineEmuera1824, false},
		{"unknown is safe", "GCREATE", []Value{Constant(0), Unknown(), Constant(1)}, EngineCommon, false},
		{"display line negative", "GETDISPLAYLINE", []Value{Constant(-1)}, EngineEmueraEM, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := legacyDefinitelyInvalidBuiltinCall(test.builtin, test.args, test.profile); got != test.want {
				t.Fatalf("definitelyInvalidBuiltinCall = %v, want %v", got, test.want)
			}
		})
	}
}

func TestSpriteRectanglePreconditionsKernel(t *testing.T) {
	args := []Value{String("s"), Constant(0), Constant(8192), Constant(0), Constant(1), Constant(1)}
	if !legacyDefinitelyInvalidBuiltinCall("SPRITECREATE", args, EngineEmueraEM) {
		t.Fatal("EMUERA-EM sprite rectangle outside image was accepted")
	}
	args[2], args[4] = Constant(8191), Constant(2)
	if legacyDefinitelyInvalidBuiltinCall("SPRITECREATE", args, EngineEmueraEM) {
		t.Fatal("EMUERA-EM accepted boundary crossing as invalid")
	}
	if !legacyDefinitelyInvalidBuiltinCall("SPRITECREATE", args, EngineEmuera1824) {
		t.Fatal("EMUERA-1824 sprite rectangle boundary was accepted")
	}
}

func TestBuiltinPreconditionsKernelRespectResourceReturns(t *testing.T) {
	states := map[string]Value{
		"$STATE:GRAPHICS:0": Constant(1),
		"$STATE:SPRITE:X":   Constant(1),
	}
	lookup := func(_ string, key string) (Value, bool) {
		value, ok := states[key]
		return value, ok
	}
	if definitelyInvalidBuiltinCallWithState("GCREATE", []Value{Constant(0), Constant(0), Constant(0)}, EngineCommon, lookup, nil) {
		t.Fatal("existing graphics should return before dimensions")
	}
	if definitelyInvalidBuiltinCallWithState("GDRAWSPRITE", []Value{Constant(0), String("X"), Constant(0), Constant(0)}, EngineCommon, lookup, nil) {
		t.Fatal("valid resources do not make a bad point an invalid call here")
	}

	states["$STATE:GRAPHICS:0"] = Constant(0)
	if definitelyInvalidBuiltinCallWithState("GDRAWSPRITE", []Value{Constant(0), String("X"), Constant(0), Constant(0)}, EngineCommon, lookup, nil) {
		t.Fatal("missing graphics should return before point arguments")
	}
}

func TestGraphicsPreconditionsKernelRespectEagerOrder(t *testing.T) {
	validDraw := []Value{Constant(0), Constant(0), Constant(0), Constant(0), Constant(1), Constant(1), Constant(0), Constant(0), Constant(1), Constant(1)}
	missing := func(_ string, key string) (Value, bool) {
		if key == "$STATE:GRAPHICS:0" {
			return Constant(0), true
		}
		return Unknown(), false
	}
	args := append([]Value{Constant(-1)}, validDraw[1:]...)
	if !definitelyInvalidBuiltinCallWithState("GDRAWG", args, EngineCommon, missing, nil) {
		t.Fatal("invalid destination ID was bypassed by missing-resource return")
	}
	args = append([]Value{Constant(0), Constant(-1)}, validDraw[2:]...)
	if definitelyInvalidBuiltinCallWithState("GDRAWG", args, EngineCommon, missing, nil) {
		t.Fatal("source ID was read after missing destination")
	}
	present := func(_ string, key string) (Value, bool) {
		if key == "$STATE:GRAPHICS:0" {
			return Constant(1), true
		}
		return Unknown(), false
	}
	if !definitelyInvalidBuiltinCallWithState("GDRAWG", args, EngineCommon, present, nil) {
		t.Fatal("invalid source ID was ignored for an existing destination")
	}
	if definitelyInvalidBuiltinCallWithState("SPRITECREATE", []Value{String(""), Constant(-1)}, EngineCommon, nil, nil) {
		t.Fatal("empty sprite name did not return before source ID")
	}
	for _, test := range []struct {
		name string
		args []Value
	}{
		{"SPRITEANIMECREATE", []Value{String(""), Constant(0), Constant(0)}},
		{"SPRITEANIMEADDFRAME", []Value{String(""), Constant(-1), Constant(0), Constant(0), Constant(0), Constant(0), Constant(0), Constant(0)}},
		{"CBGSETSPRITE", []Value{String(""), Constant(0), Constant(-1), Constant(-1)}},
		{"GDRAWSPRITE", []Value{Constant(0), String(""), Constant(0), Constant(0), Constant(0), Constant(0)}},
	} {
		if definitelyInvalidBuiltinCallWithState(test.name, test.args, EngineCommon, nil, nil) {
			t.Fatalf("%s empty name did not return before later arguments", test.name)
		}
	}
	if definitelyInvalidBuiltinCallWithState("CBGSETG", []Value{Constant(0), Constant(0), Constant(0), Constant(0)}, EngineCommon, missing, nil) {
		t.Fatal("CBGSETG coordinates were read after missing graphics")
	}
	present = func(_ string, key string) (Value, bool) {
		if key == "$STATE:GRAPHICS:0" {
			return Constant(1), true
		}
		return Unknown(), false
	}
	if !definitelyInvalidBuiltinCallWithState("CBGSETG", []Value{Constant(0), Constant(math.MaxInt32 + 1), Constant(0), Constant(0)}, EngineCommon, present, nil) {
		t.Fatal("invalid CBGSETG coordinates were ignored")
	}
	present = func(_ string, key string) (Value, bool) {
		if key == "$STATE:SPRITE:S" {
			return Constant(1), true
		}
		return Unknown(), false
	}
	if !definitelyInvalidBuiltinCallWithState("CBGSETSPRITE", []Value{String("s"), Constant(math.MaxInt32 + 1), Constant(0), Constant(0)}, EngineCommon, present, nil) {
		t.Fatal("invalid CBGSETSPRITE coordinates were ignored")
	}
}

func TestXMLPreconditionsKernelRespectResourceReturns(t *testing.T) {
	if !definitelyInvalidBuiltinCallWithState("XML_DOCUMENT", []Value{Constant(1), String("<")}, EngineEmueraEM, nil, nil) {
		t.Fatal("malformed XML document was not rejected")
	}
	if !definitelyInvalidBuiltinCallWithState("XML_SET", []Value{Constant(1), String("/["), String("x")}, EngineEmueraEM, nil, nil) {
		t.Fatal("malformed XPath was not rejected")
	}
	lookup := func(_ string, key string) (Value, bool) {
		value, ok := map[string]Value{"$STATE:XML:1": Constant(1)}[key]
		return value, ok
	}
	if definitelyInvalidBuiltinCallWithState("XML_DOCUMENT", []Value{Constant(1), String("<")}, EngineEmueraEM, lookup, nil) {
		t.Fatal("existing XML document did not bypass parsing")
	}
	lookup = func(_ string, key string) (Value, bool) {
		value, ok := map[string]Value{"$STATE:XML:1": Constant(0)}[key]
		return value, ok
	}
	if definitelyInvalidBuiltinCallWithState("XML_SET", []Value{Constant(1), String("/["), String("x")}, EngineEmueraEM, lookup, nil) {
		t.Fatal("missing XML document did not bypass XPath evaluation")
	}
	if !definitelyInvalidBuiltinCallWithState("XML_SET", []Value{String("<d/>"), String("/["), String("x")}, EngineEmueraEM, lookup, nil) {
		t.Fatal("inline XML document incorrectly bypassed XPath validation")
	}
}

func TestBuiltinPreconditionsKernelMatrixEvidence(t *testing.T) {
	args := []Value{Constant(0), Constant(0), Constant(0), Constant(1), Constant(1), Constant(1), Constant(0), Constant(1), Constant(1), Constant(1), Unknown()}
	if definitelyInvalidBuiltinCallWithState("GDRAWG", args, EngineCommon, nil, func(int) (bool, bool) { return false, false }) {
		t.Fatal("unknown matrix declaration must be ignored")
	}
	if !definitelyInvalidBuiltinCallWithState("GDRAWG", args, EngineCommon, nil, func(int) (bool, bool) { return false, true }) {
		t.Fatal("known undersized matrix must be rejected")
	}
}

func TestHTMLStringLinesWidthUsesRuntimeFontSize(t *testing.T) {
	args := []Value{String("x"), Constant(-100000000)}
	if definitelyInvalidBuiltinCallWithState("HTML_STRINGLINES", args, EngineEmueraEM, nil, nil, 24) {
		t.Fatal("overflowed width was rejected with font size 24")
	}
	if !definitelyInvalidBuiltinCallWithState("HTML_STRINGLINES", args, EngineEmueraEM, nil, nil, 18) {
		t.Fatal("negative width was accepted with font size 18")
	}
	if definitelyInvalidBuiltinCallWithState("HTML_STRINGLINES", args, EngineEmueraEM, nil, nil, -1) {
		t.Fatal("unknown font size rejected an overflow-sensitive width")
	}
	if !definitelyInvalidBuiltinCallWithState("HTML_STRINGLINES", []Value{String("x"), Constant(-1)}, EngineEmueraEM, nil, nil, -1) {
		t.Fatal("unknown font size missed the universally negative width")
	}
}
