package eval

import (
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestOutputBuiltinReferenceAliases(t *testing.T) {
	arena := flowir.NewExprArena()
	args := []flowir.OperandIR{flowir.NewOperandIRIn(arena, `"A"`), flowir.NewOperandIRIn(arena, "OUT:1")}
	state := flowvalue.Env{"$CONTEXT:REF:OUT": flowvalue.Constant(1), "USER_A": flowvalue.Constant(7), "$ARRAY:USER_A:0": flowvalue.Constant(7), "$ARRAY:USER_A:1": flowvalue.Constant(8)}
	if !ApplyOutputBuiltinEffects("ENUMFUNCBEGINSWITH", args, MapStateView{Values: state}) {
		t.Fatal("output call not recognized")
	}
	for _, key := range []string{"USER_A", "$ARRAY:USER_A:0", "$ARRAY:USER_A:1"} {
		if state[key].Tracked() {
			t.Errorf("whole-array reference retained %s: %+v", key, state[key])
		}
	}
}

func TestRegexpWithoutOutputsPreservesState(t *testing.T) {
	arena := flowir.NewExprArena()
	args := []flowir.OperandIR{flowir.NewOperandIRIn(arena, `"x"`), flowir.NewOperandIRIn(arena, `"x"`)}
	state := flowvalue.Env{"USER_A": flowvalue.Constant(7), "RESULTS": flowvalue.StringConstant("old")}
	if !ApplyOutputBuiltinEffects("REGEXPMATCH", args, MapStateView{Values: state}) {
		t.Fatal("output call not recognized")
	}
	if !state["USER_A"].IsConstant() || state["USER_A"].Min != 7 || state["RESULTS"].Text != "old" {
		t.Fatalf("no-output regex mutated facts: %+v", state)
	}
}

func TestImplicitOutputBuiltinFootprints(t *testing.T) {
	for _, tc := range []struct {
		name    string
		changed []int
	}{
		{"CHKDATA", []int{0}},
		{"CHKCHARADATA", []int{0}},
		{"HTML_SUBSTRING", []int{0, 1}},
		{"FIND_CHARADATA", []int{0, 1, 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := flowvalue.Env{
				"$ARRAY:RESULTS:0": flowvalue.StringConstant("zero"), "$ARRAY:RESULTS:1": flowvalue.StringConstant("one"), "$ARRAY:RESULTS:2": flowvalue.StringConstant("two"), "$ARRAY:RESULT:0": flowvalue.Constant(7),
				"$CONTEXT:HAS_REF": flowvalue.Constant(1), "$CONTEXT:REF:USER_S": flowvalue.Constant(1), "$CONTEXT:REF:USER_N": flowvalue.Constant(1),
				"$ARRAY:USER_S:0": flowvalue.StringConstant("zero"), "$ARRAY:USER_S:1": flowvalue.StringConstant("one"), "$ARRAY:USER_S:2": flowvalue.StringConstant("two"), "$ARRAY:USER_N:0": flowvalue.Constant(9),
			}
			if !ApplyOutputBuiltinEffects(tc.name, nil, MapStateView{Values: state}) {
				t.Fatal("output call not recognized")
			}
			for i, key := range []string{"$ARRAY:RESULTS:0", "$ARRAY:RESULTS:1", "$ARRAY:RESULTS:2"} {
				changed := false
				for _, n := range tc.changed {
					changed = changed || n == i
				}
				if got := state[key].Tracked(); got == changed {
					t.Errorf("%s tracked=%v, changed=%v", key, got, changed)
				}
			}
			if !state["$ARRAY:RESULT:0"].IsConstant() {
				t.Fatal("expression output changed RESULT")
			}
			for i, key := range []string{"$ARRAY:USER_S:0", "$ARRAY:USER_S:1", "$ARRAY:USER_S:2"} {
				changed := false
				for _, n := range tc.changed {
					changed = changed || n == i
				}
				if got := state[key].Tracked(); got == changed {
					t.Errorf("%s tracked=%v, changed=%v", key, got, changed)
				}
			}
			if !state["$ARRAY:USER_N:0"].IsConstant() {
				t.Fatal("string output changed numeric REF")
			}

		})
	}
}
