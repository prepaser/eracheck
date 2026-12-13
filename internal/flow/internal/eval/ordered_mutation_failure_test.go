package eval

import (
	"testing"

	flowexecution "github.com/prepaser/eracheck/internal/flow/internal/execution"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
)

func TestMutableOperandsStopAtDivisionFailure(t *testing.T) {
	for _, tc := range []struct {
		first string
		want  int
	}{
		{"1 / 0", 0},
		{"USER_I++ + (1 / 0)", 1},
		{"(1 / 0) + USER_I++", 0},
		{"USER_I++ / 0", 0},
	} {
		t.Run(tc.first, func(t *testing.T) {
			values := abstractEnv{"USER_I": constant(0)}
			operands := []flowir.OperandIR{newOperandIR(tc.first), newOperandIR("USER_I++")}
			var outcome flowexecution.Outcome
			evaluateMutableOperandSlice(operands, MapStateView{Values: values}, &outcome)
			if outcome.Completion != pkexpr.CompletionFailed || outcome.Reached != 1 {
				t.Fatalf("outcome = %+v", outcome)
			}
			if got := values["USER_I"]; !got.IsConstant() || got.Min != tc.want {
				t.Fatalf("USER_I = %+v, want %d", got, tc.want)
			}
		})
	}
}

func TestMutableOperandsSkipUnreachedDivision(t *testing.T) {
	values := abstractEnv{"USER_I": constant(0)}
	operands := []flowir.OperandIR{newOperandIR("0 && (1 / 0)"), newOperandIR("USER_I++")}
	var outcome flowexecution.Outcome
	evaluateMutableOperandSlice(operands, MapStateView{Values: values}, &outcome)
	if outcome.Stops() || outcome.Reached != 2 {
		t.Fatalf("outcome = %+v", outcome)
	}
	if got := values["USER_I"]; !got.IsConstant() || got.Min != 1 {
		t.Fatalf("USER_I = %+v, want 1", got)
	}
}

func TestAssignmentStopsWhenTargetSelectorFails(t *testing.T) {
	ir := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement("USER_A:(USER_I++ + 1 / 0) = USER_J++"))
	values := abstractEnv{"USER_I": constant(0), "USER_J": constant(0), "$ARRAY:USER_A:0": constant(7)}
	state := MapStateView{Values: values}
	var outcome flowexecution.Outcome
	transferAssignmentState(ir, state, nil, &outcome)
	if outcome.Completion != pkexpr.CompletionFailed || outcome.Reached != 2 {
		t.Fatalf("outcome = %+v", outcome)
	}
	for name, want := range map[string]int{"USER_I": 1, "USER_J": 1, "$ARRAY:USER_A:0": 7} {
		if got := values[name]; !got.IsConstant() || got.Min != want {
			t.Errorf("%s = %+v, want %d", name, got, want)
		}
	}
}

func TestUnknownArraySelectorDoesNotSkipLaterMutation(t *testing.T) {
	operand := newOperandIR("USER_A:USER_K:USER_I++")
	node, ok := operand.Node()
	if !ok {
		t.Fatal("invalid array operand")
	}
	values := abstractEnv{"USER_I": constant(0)}
	state := MapStateView{Values: values}
	_, known := AbstractArrayNaturalKeyStateID(operand.Arena, node, Context{Reader: state, Editor: state})
	if known || !values["USER_I"].IsConstant() || values["USER_I"].Min != 1 {
		t.Fatalf("known = %v, USER_I = %+v", known, values["USER_I"])
	}
}

func TestMutableCaseRespectsSelection(t *testing.T) {
	ir := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement("CASE USER_I++, USER_J++"))
	for _, tc := range []struct {
		name         string
		selected     *int
		wantI, wantJ int
	}{
		{"first match", new(0), 1, 0},
		{"second reached", new(2), 1, 1},
		{"unknown selection", nil, -1, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values := abstractEnv{"USER_I": constant(0), "USER_J": constant(0)}
			var outcome flowexecution.Outcome
			evaluateMutableCase(ir, MapStateView{Values: values}, &outcome, tc.selected)
			i := values["USER_I"]
			if outcome.Stops() || tc.wantI < 0 && (!i.Known() || i.Min != 0 || i.Max != 1) || tc.wantI >= 0 && (!i.IsConstant() || i.Min != tc.wantI) {
				t.Fatalf("outcome = %+v, USER_I = %+v", outcome, values["USER_I"])
			}
			j := values["USER_J"]
			if tc.wantJ < 0 {
				if !j.Known() || j.Min != 0 || j.Max != 1 {
					t.Fatalf("USER_J = %+v, want [0, 1]", j)
				}
			} else if !j.IsConstant() || j.Min != tc.wantJ {
				t.Fatalf("USER_J = %+v, want %d", j, tc.wantJ)
			}
		})
	}
}

func TestArrayGuardMutationsUseReachedPrefix(t *testing.T) {
	for _, tc := range []struct {
		source    string
		mutations int
	}{
		{"ARRAYSHIFT USER_A,USER_I++,USER_I++,USER_I++,USER_I++", 1},
		{"ARRAYSHIFT USER_A,1,USER_I++,USER_I++,0", 1},
		{"ARRAYSHIFT USER_A,1,USER_I++,USER_I++,2", 2},
		{"ARRAYSORT USER_A,FORWARD,USER_I++,USER_I++", 2},
	} {
		ir := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement(tc.source))
		values := abstractEnv{"USER_I": constant(0), "USER_Z": constant(4)}
		out := TransferAbstractIRWithAuthority(ir, values, nil, nil, nil, false, false, nil)
		if i, z := out["USER_I"], out["USER_Z"]; !i.IsConstant() || i.Min != tc.mutations || !z.IsConstant() || z.Min != 4 {
			t.Errorf("%s: state=%+v", tc.source, out)
		}
	}
}
