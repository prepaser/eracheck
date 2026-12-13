package eval

import (
	"math"
	"strings"
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func TestCharacterStateAdditions(t *testing.T) {
	tests := []struct {
		name    string
		command string
		in      abstractValue
		want    abstractValue
	}{
		{"default adds one or two", "ADDDEFCHARA", constant(3), interval(4, 5)},
		{"copy increments", "ADDCOPYCHARA 0", constant(1), constant(2)},
		{"duplicate copies increment", "ADDCOPYCHARA 0, 0", constant(1), constant(3)},
		{"sequential copies see appended slots", "ADDCOPYCHARA 0, 1", constant(1), constant(3)},
		{"invalid copy forgets count", "ADDCOPYCHARA 1", constant(1), unknown()},
		{"unknown copy forgets count", "ADDCOPYCHARA X", constant(1), unknown()},
		{"unknown count stays unknown", "ADDCOPYCHARA 0", unknown(), unknown()},
		{"void overflow forgets count", "ADDVOIDCHARA", constant(math.MaxInt32), unknown()},
		{"default upper bound saturates", "ADDDEFCHARA", constant(math.MaxInt32 - 1), constant(math.MaxInt32)},
		{"default overflow forgets count", "ADDDEFCHARA", constant(math.MaxInt32), unknown()},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			in := abstractEnv{"CHARANUM": test.in, "X": interval(0, 1)}
			if !test.in.Tracked() {
				delete(in, "CHARANUM")
			}
			out := transferAbstract(parseStatement(test.command), in)
			got, _ := abstractLookup(out, "CHARANUM")
			if got.Kind != test.want.Kind || got.Min != test.want.Min || got.Max != test.want.Max {
				t.Fatalf("CHARANUM = %#v, want %#v", got, test.want)
			}
		})
	}
}

func TestCharacterStatePickupUsesDistinctExactSlots(t *testing.T) {
	tests := []struct {
		command string
		want    abstractValue
	}{
		{"PICKUPCHARA 2, 2, 0", constant(2)},
		{"PICKUPCHARA 3", unknown()},
		{"PICKUPCHARA TARGET", unknown()},
		{"PICKUPCHARA", unknown()},
	}
	for _, test := range tests {
		out := transferAbstract(parseStatement(test.command), abstractEnv{"CHARANUM": constant(3)})
		got, _ := abstractLookup(out, "CHARANUM")
		if got.Kind != test.want.Kind || got.Min != test.want.Min || got.Max != test.want.Max {
			t.Errorf("%s CHARANUM = %#v, want %#v", test.command, got, test.want)
		}
	}
}

func TestBuiltinTargetWritesInvalidateOnlyChangedSelector(t *testing.T) {
	for _, test := range []struct {
		command string
		target  int
		other   int
		changed bool
	}{
		{"SETBIT TARGET,0", 0, 0, true},
		{"SETBIT TARGET,0", 1, 0, false},
		{"CLEARBIT TARGET,0", 1, 0, true},
		{"CLEARBIT TARGET,0", 0, 0, false},
		{"INVERTBIT TARGET,0", 0, 0, true},
		{"SWAP TARGET,USER_B", 0, 1, true},
		{"SWAP TARGET,USER_B", 0, 0, false},
		{"VARSET TARGET,1,0,1", 0, 0, true},
		{"VARSET TARGET,0,0,1", 0, 0, false},
		{"TIMES TARGET,0", 1, 0, true},
		{"TIMES TARGET,1", 1, 0, false},
	} {
		state := abstractEnv{"TARGET": constant(test.target), "USER_B": constant(test.other), "$ARRAY:CFLAG:0": constant(1)}
		out := transferAbstract(parseStatement(test.command), state)
		_, retained := out["$ARRAY:CFLAG:0"]
		if retained == test.changed {
			t.Errorf("%s with TARGET=%d: implicit fact retained=%v", test.command, test.target, retained)
		}
	}
}

func TestCharacterStateCopyAndSwapPreserveCount(t *testing.T) {
	for _, test := range []struct {
		command string
		first   int
	}{{"COPYCHARA 0, 1", 7}, {"SWAPCHARA 0, 1", 3}} {
		out := transferAbstract(parseStatement(test.command), abstractEnv{
			"CHARANUM":         interval(2, 4),
			"X":                constant(1),
			"$ARRAY:CFLAG:0:0": constant(7),
			"$ARRAY:CFLAG:1:0": constant(3),
		})
		if got := out["CHARANUM"]; !got.Known() || got.Min != 2 || got.Max != 4 {
			t.Errorf("%s CHARANUM = %#v", test.command, got)
		}
		for name, want := range map[string]int{"$ARRAY:CFLAG:0:0": test.first, "$ARRAY:CFLAG:1:0": 7} {
			if got, ok := out[name]; ok && got.Kind != unknown().Kind && (!got.Known() || want < got.Min || want > got.Max) {
				t.Errorf("%s retained stale %s = %#v", test.command, name, got)
			}
		}
	}
}

func TestClassifyExactCharacterSlot(t *testing.T) {
	state := MapStateView{Values: abstractEnv{"X": constant(1)}}
	tests := []struct {
		source string
		count  abstractValue
		want   characterSlotClassification
	}{
		{"0", constant(2), characterSlotValid},
		{"X", constant(2), characterSlotValid},
		{"-1", constant(2), characterSlotInvalid},
		{"2", constant(2), characterSlotInvalid},
		{"Y", constant(2), characterSlotUnknown},
		{"0", interval(1, 2), characterSlotUnknown},
	}
	for _, test := range tests {
		ir := flowir.NewStatementIR(flowir.Location{}, parseStatement("ADDCOPYCHARA "+test.source))
		arg, ok := ir.CachedOperands().At(0)
		if !ok {
			t.Fatalf("missing operand for %q", test.source)
		}
		_, got := classifyExactCharacterSlot(arg, test.count, state)
		if got != test.want {
			t.Errorf("slot %s with count %#v classified %d, want %d", test.source, test.count, got, test.want)
		}
	}
}

func TestCharacterArrayMutationsInvalidateSelectorAliases(t *testing.T) {
	for _, test := range []struct {
		command string
		value   int
		known   bool
	}{
		{"SETBIT CFLAG:0, 1", 3, true}, {"CLEARBIT CFLAG:0, 0", 0, true}, {"INVERTBIT CFLAG:0, 0", 0, true},
		{"POWER CFLAG:0, 2", 0, false}, {"TIMES CFLAG:0, 2", 0, false}, {"SWAP CFLAG:0, CFLAG:1", 0, false},
	} {
		t.Run(test.command, func(t *testing.T) {
			state := abstractEnv{
				"TARGET":           constant(0),
				"$ARRAY:CFLAG:0":   constant(1),
				"$ARRAY:CFLAG:0:0": constant(1),
				"$ARRAY:CFLAG:1":   constant(2),
				"$ARRAY:CFLAG:0:1": constant(2),
				"OTHER":            constant(7),
			}
			out := transferAbstract(parseStatement(test.command), state)
			for name, value := range out {
				if strings.HasPrefix(name, "$ARRAY:CFLAG:") && (!test.known || !value.IsConstant() || value.Min != test.value) {
					t.Fatalf("%s retained stale character fact %s=%#v: %#v", test.command, name, value, out)
				}
			}
			if value := out["OTHER"]; !value.IsConstant() || value.Min != 7 {
				t.Fatalf("%s removed unrelated fact: %#v", test.command, out)
			}
		})
	}
}
