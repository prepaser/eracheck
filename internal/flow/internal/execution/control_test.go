package execution

import (
	"reflect"
	"strconv"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func TestCaseReachedOperands(t *testing.T) {
	operand := func(source string) ir.OperandIR { return ir.NewOperandIRIn(nil, source) }
	clauses := []ir.CaseClauseIR{
		{Values: []ir.OperandIR{operand("2"), operand("4")}},
		{Operator: ">", Comparison: true, Values: []ir.OperandIR{operand("7")}},
		{Values: []ir.OperandIR{operand("9")}},
	}
	for _, tt := range []struct {
		selected int
		known    bool
		want     []string
	}{
		{1, true, []string{"2", "7", "9"}},
		{3, true, []string{"2", "4"}},
		{5, true, []string{"2", "4", "7", "9"}},
		{8, true, []string{"2", "4", "7"}},
		{9, false, []string{"2"}},
	} {
		var seen []string
		got := ReachedCaseOperands(clauses, tt.selected, tt.known, func(v ir.OperandIR) ir.OperandIR { return v }, func(v ir.OperandIR) (int, bool) {
			seen = append(seen, v.Source())
			n, err := strconv.Atoi(v.Source())
			return n, err == nil
		})
		if !reflect.DeepEqual(seen, tt.want) || len(got) != len(tt.want) {
			t.Fatalf("selected %d, known %t: evaluated %v, operands %v, want %v", tt.selected, tt.known, seen, got, tt.want)
		}
	}
}

func TestForRuntimeOperandOrder(t *testing.T) {
	args := []ir.OperandIR{ir.NewOperandIRIn(nil, "I"), ir.NewOperandIRIn(nil, "START"), ir.NewOperandIRIn(nil, "END")}
	plan := Plan{Execution: contracts.Execution{Operation: contracts.OpFor}}
	got, ok := ControlOperands(plan, args, nil)
	if !ok || got[0].Source() != "START" || got[1].Source() != "I" || got[2].Source() != "END" || args[0].Source() != "I" {
		t.Fatalf("FOR order = %#v, original = %#v", got, args)
	}
}

func TestControlOperandDivisionCandidates(t *testing.T) {
	for _, tt := range []struct {
		source string
		want   bool
	}{
		{"USER_N + 1", false},
		{"USER_N / 2", true},
		{"USER_A:(USER_N % 3)", true},
		{"USER_N ? 4 # 10 / USER_N", true},
		{"USER_F(USER_N)", true},
		{"USER_N +", true},
	} {
		operand := ir.NewOperandIRIn(nil, tt.source)
		if got := Inspect(operand)&Division != 0; got != tt.want {
			t.Errorf("%q: got %t, want %t", tt.source, got, tt.want)
		}
	}
}
