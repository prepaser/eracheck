package eval

import (
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	"github.com/prepaser/eracheck/internal/model"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestProofResourceStateResultFactKeys(t *testing.T) {
	for _, test := range []struct {
		family string
		value  abstractValue
		want   string
	}{
		{family: "map", value: stringConstant("item"), want: "$STATE:MAP:item"},
		{family: "xml", value: constant(2), want: "$STATE:XML:2"},
		{family: "datatable", value: stringConstant("item"), want: "$STATE:DT:item"},
		{family: "graphics", value: constant(2), want: "$STATE:GRAPHICS:2"},
		{family: "sprite", value: stringConstant("asset"), want: "$STATE:SPRITE:ASSET"},
	} {
		t.Run(test.family, func(t *testing.T) {
			family, ok := resourceStateResultFamily(test.family)
			if !ok {
				t.Fatalf("resource family %q not modeled", test.family)
			}
			got, ok := ResourceStateKeyValueForProfile(family, test.value, pkvalue.EngineEmueraEM)
			if !ok || got != test.want {
				t.Fatalf("fact key = %q, %v; want %q, true", got, ok, test.want)
			}
		})
	}
	if _, ok := ResourceStateKeyValueForProfile(contracts.BuiltinResourceSprite, stringConstant(""), pkvalue.EngineEmueraEM); ok {
		t.Fatal("empty sprite key was accepted")
	}
}

func TestDataTableReleaseReturnsSuccessForEitherState(t *testing.T) {
	for _, test := range []struct {
		name string
		want abstractValue
	}{
		{name: "present", want: constant(1)},
		{name: "absent", want: constant(0)},
	} {
		current := test.want
		got, ok := resourceOperationValue(contracts.BuiltinResourceDataTable, contracts.BuiltinResourceRelease, "$STATE:DT:item", current, true)
		if !ok || !got.IsConstant() || got.Min != 1 {
			t.Fatalf("%s release result = %#v, %v; want 1, true", test.name, got, ok)
		}
	}
}

func TestResourceStateResultLiteralRejectsName(t *testing.T) {
	arena := flowir.NewExprArena()
	integer, ok := flowir.ParseExprInto(arena, "2")
	if !ok {
		t.Fatal("integer literal failed to parse")
	}
	if value, ok := resourceStateResultLiteralExpression(arena, integer); !ok || !value.IsConstant() || value.Min != 2 {
		t.Fatalf("literal result = %#v, %v; want 2, true", value, ok)
	}
	name, ok := flowir.ParseExprInto(arena, "X")
	if !ok {
		t.Fatal("name expression failed to parse")
	}
	if _, ok := resourceStateResultLiteralExpression(arena, name); ok {
		t.Fatal("nonliteral resource argument was accepted")
	}
}

func TestFormattedResourceLiterals(t *testing.T) {
	for _, test := range []struct {
		source string
		known  bool
	}{
		{`"item"`, true},
		{`@"item"`, true},
		{`@"{USER_N}"`, false},
	} {
		arena := flowir.NewExprArena()
		operand := flowir.NewOperandIRIn(arena, test.source)
		if !operand.Parsed {
			t.Fatalf("could not parse %s", test.source)
		}
		if _, known := resourceStateResultLiteralExpression(arena, operand.Expression); known != test.known {
			t.Errorf("resource argument %s: known=%t, want %t", test.source, known, test.known)
		}
		if known := mapLifecycleLiteralOperand(operand); known != test.known {
			t.Errorf("map argument %s: known=%t, want %t", test.source, known, test.known)
		}
	}
}

func TestMapLifecycleCallRejectsDynamicFormattedName(t *testing.T) {
	state := Context{Reader: MapStateView{Values: abstractEnv{abstractEmueraEMProfileFact: constant(1), "$STATE:MAP:item": constant(0), "$STATE:MAP:{USER_N}": constant(0)}}}
	for _, test := range []struct {
		source string
		known  bool
	}{
		{`"item"`, true},
		{`@"item"`, true},
		{`@"{USER_N}"`, false},
	} {
		arena := flowir.NewExprArena()
		operand := flowir.NewOperandIRIn(arena, test.source)
		call := abstractCallIR{arena: arena, name: "MAP_SIZE", args: []model.ExprID{operand.Expression}}
		if _, known := transferMapLifecycleCallState(call, state); known != test.known {
			t.Errorf("map call %s: known=%t, want %t", test.source, known, test.known)
		}
	}
}
