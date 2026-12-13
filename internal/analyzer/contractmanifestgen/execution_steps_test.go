package main

import (
	"math"
	"reflect"
	"strconv"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	kernel "github.com/prepaser/eracheck/internal/proofkernel/contracts"
)

func TestExecutionOperandSteps(t *testing.T) {
	v, ref, read, write, id, meta := contracts.OperandValue, contracts.OperandReference, contracts.OperandRead, contracts.OperandWrite, contracts.OperandIdentifier, contracts.OperandMetadata
	tests := []struct {
		name   string
		count  int
		modern bool
		want   []contracts.OperandStep
	}{
		{"TIMES", 3, false, []contracts.OperandStep{{Index: 0, Role: v}}},
		{"POWER", 3, false, []contracts.OperandStep{{Index: 1, Role: v}, {Index: 2, Role: v}, {Index: 0, Role: ref}}},
		{"SWAP", 2, false, []contracts.OperandStep{{Index: 0, Role: v}, {Index: 1, Role: v}}},
		{"VARSET", 4, false, []contracts.OperandStep{{Index: 0, Role: ref}, {Index: 3, Role: v}, {Index: 2, Role: v}, {Index: 1, Role: v}}},
		{"CVARSET", 5, false, []contracts.OperandStep{{Index: 0, Role: ref}, {Index: 1, Role: v}, {Index: 3, Role: v}, {Index: 4, Role: v}, {Index: 2, Role: v}}},
		{"DT_COLUMN_OPTIONS", 6, true, []contracts.OperandStep{{Index: 1, Role: v}, {Index: 0, Role: v}, {Index: 2, Role: meta}, {Index: 3, Role: v}, {Index: 4, Role: meta}, {Index: 5, Role: v}}},
		{"SETBIT", 3, false, []contracts.OperandStep{{Index: 1, Role: v}, {Index: 0, Role: read}, {Index: 0, Role: write}, {Index: 2, Role: v}, {Index: 0, Role: read}, {Index: 0, Role: write}}},
		{"SPLIT", 3, false, []contracts.OperandStep{{Index: 0, Role: v}, {Index: 1, Role: v}, {Index: 2, Role: id}}},
		{"HTML_TAGSPLIT", 2, false, []contracts.OperandStep{{Index: 0, Role: v}, {Index: 1, Role: id}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			op := contracts.ExecutionFor(tt.name).Operation
			got, ok := contracts.OperandSteps(op, tt.count, tt.modern)
			if !ok || !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("steps = %v, %v; want %v", got, ok, tt.want)
			}
			kop := kernel.ExecutionFor(tt.name).Operation
			kg, kok := kernel.OperandSteps(kop, tt.count, tt.modern)
			if !kok || len(kg) != len(got) {
				t.Fatalf("kernel steps = %v, %v", kg, kok)
			}
			for i := range got {
				if got[i].Index != kg[i].Index || int(got[i].Role) != int(kg[i].Role) {
					t.Fatalf("kernel steps = %v; want %v", kg, got)
				}
			}
		})
	}
	if _, ok := contracts.OperandSteps(contracts.OpUnknown, 1, false); ok {
		t.Fatal("unknown operation accepted")
	}
	if _, ok := contracts.OperandSteps(contracts.OpBits, -1, false); ok {
		t.Fatal("negative operand count accepted")
	}
}

func TestArrayShiftStepsAndDecisions(t *testing.T) {
	for _, test := range []struct {
		count int
		want  []int
	}{
		{0, nil}, {2, []int{0, 1}}, {3, []int{0, 1, 2}},
		{4, []int{0, 1, 3, 2}}, {5, []int{0, 1, 3, 4, 2}},
	} {
		steps, _ := contracts.GuardedOperandSteps(contracts.OpArrayShift, test.count)
		verifier, _ := kernel.GuardedOperandSteps(kernel.OpArrayShift, test.count)
		var indices []int
		for i, step := range steps {
			indices = append(indices, step.Index)
			if i >= len(verifier) || step.Index != verifier[i].Index || int(step.Role) != int(verifier[i].Role) {
				t.Fatalf("count %d: analyzer %v, verifier %v", test.count, steps, verifier)
			}
		}
		if !reflect.DeepEqual(indices, test.want) || len(verifier) != len(steps) {
			t.Fatalf("count %d: got %v, want %v", test.count, indices, test.want)
		}
	}
	steps, ok := contracts.GuardedOperandSteps(contracts.OpArraySort, 4)
	verifier, verified := kernel.GuardedOperandSteps(kernel.OpArraySort, 4)
	if !ok || !verified || len(steps) != 4 || len(verifier) != 4 || steps[1].Role != contracts.OperandMetadata {
		t.Fatalf("array sort steps = %v, verifier %v", steps, verifier)
	}
	for i := range steps {
		if steps[i].Index != i || steps[i].Index != verifier[i].Index || int(steps[i].Role) != int(verifier[i].Role) {
			t.Fatalf("array sort steps = %v, verifier %v", steps, verifier)
		}
	}
	for _, index := range []int{2, 3} {
		for _, value := range []int32{-1, 0, 1} {
			got := contracts.GuardedOperandDecision(contracts.OpArraySort, index, value)
			verified := kernel.GuardedOperandDecision(kernel.OpArraySort, index, value)
			want := contracts.OperandContinue
			if value < 0 {
				want = contracts.OperandReject
			}
			if index == 3 && value == 0 {
				want = contracts.OperandStop
			}
			if got != want || int(got) != int(verified) {
				t.Fatalf("array sort arg %d value %d: got %v, verifier %v, want %v", index, value, got, verified, want)
			}
		}
	}
	for _, test := range []struct {
		index int
		value int32
		want  contracts.OperandDecision
	}{
		{1, 0, contracts.OperandStop}, {1, -1, contracts.OperandContinue},
		{3, -1, contracts.OperandReject}, {3, 0, contracts.OperandContinue},
		{4, -1, contracts.OperandReject}, {4, 0, contracts.OperandStop}, {4, 1, contracts.OperandContinue},
	} {
		if got, verified := contracts.GuardedOperandDecision(contracts.OpArrayShift, test.index, test.value), kernel.GuardedOperandDecision(kernel.OpArrayShift, test.index, test.value); got != test.want || int(got) != int(verified) {
			t.Fatalf("argument %d value %d: analyzer %v, verifier %v, want %v", test.index, test.value, got, verified, test.want)
		}
	}
}

func TestBitUpdateNativeResults(t *testing.T) {
	if strconv.IntSize != 64 {
		t.Skip("64-bit runtime")
	}
	minValue, maxValue := int64(math.MinInt64), int64(math.MaxInt64)
	for _, test := range []struct {
		command string
		current int
		bit     int
		want    int
		valid   bool
	}{
		{"SETBIT", 0, 63, int(minValue), true},
		{"CLEARBIT", -1, 63, int(maxValue), true},
		{"INVERTBIT", -1, 0, -2, true},
		{"SETBIT", 0, -1, 0, false},
		{"SETBIT", 0, 64, 0, false},
		{"UNKNOWN", 0, 0, 0, false},
	} {
		got, ok := contracts.UpdateBit(test.command, test.current, test.bit)
		verified, verifiedOK := kernel.UpdateBit(test.command, test.current, test.bit)
		if got != test.want || ok != test.valid || verified != got || verifiedOK != ok {
			t.Errorf("%s %d,%d: got %d,%v verifier %d,%v; want %d,%v", test.command, test.current, test.bit, got, ok, verified, verifiedOK, test.want, test.valid)
		}
	}
}

func TestForGuardedOperandSteps(t *testing.T) {
	for _, test := range []struct {
		count int
		want  []int
	}{
		{0, nil}, {2, []int{0, 1}}, {3, []int{1, 0, 2}},
		{4, []int{1, 0, 2, 3}}, {5, []int{1, 0, 2, 3, 4}},
	} {
		steps, ok := contracts.GuardedOperandSteps(contracts.OpFor, test.count)
		verified, valid := kernel.GuardedOperandSteps(kernel.OpFor, test.count)
		var indices []int
		for i, step := range steps {
			indices = append(indices, step.Index)
			if i >= len(verified) || step.Index != verified[i].Index || int(step.Role) != int(verified[i].Role) {
				t.Fatalf("count %d: analyzer %v, verifier %v", test.count, steps, verified)
			}
		}
		if !ok || !valid || !reflect.DeepEqual(indices, test.want) || len(verified) != len(steps) {
			t.Fatalf("count %d: analyzer %v, verifier %v, want %v", test.count, steps, verified, test.want)
		}
	}
}

func TestTimedInputSchedule(t *testing.T) {
	for _, test := range []struct {
		count  int
		modern bool
		want   []int
	}{
		{0, true, nil}, {4, true, []int{0, 1, 2, 3}}, {5, true, []int{0, 1, 4, 2, 3}},
		{5, false, []int{0, 1, 2, 3}},
	} {
		steps, n := contracts.TimedInputIndexes(contracts.InputTimedNumber, test.count, test.modern)
		verifier, m := kernel.TimedInputIndexes(kernel.InputTimedNumber, test.count, test.modern)
		if !reflect.DeepEqual(steps[:n], append([]int{}, test.want...)) || n != m || steps != verifier {
			t.Fatalf("count %d modern %v: got %v verifier %v, want %v", test.count, test.modern, steps[:n], verifier[:m], test.want)
		}
	}
	for _, test := range []struct {
		command  string
		duration int
		want     bool
	}{
		{"TWAIT", -1, false}, {"TWAIT", 0, false}, {"TWAIT", 1, true},
		{"INPUTMOUSEKEY", -1, false}, {"INPUTMOUSEKEY", 0, false}, {"INPUTMOUSEKEY", 1, true},
	} {
		got := contracts.TimerStarts(test.command, test.duration)
		if got != test.want || kernel.TimerStarts(test.command, test.duration) != got {
			t.Errorf("%s %d: got %v, want %v", test.command, test.duration, got, test.want)
		}
	}
}

func TestBinaryExecutionOrder(t *testing.T) {
	for _, tc := range []struct {
		op           string
		left, result int
	}{
		{"&&", 0, 0}, {"!&", 0, 1}, {"||", -1, 1}, {"!|", -1, 0},
	} {
		for _, eval := range []func(string, int, bool) (int, bool){contracts.ShortCircuit, kernel.ShortCircuit} {
			if v, skip := eval(tc.op, tc.left, true); !skip || v != tc.result {
				t.Errorf("%s left %d: got %d, skip %v", tc.op, tc.left, v, skip)
			}
			if _, skip := eval(tc.op, tc.left, false); skip {
				t.Errorf("%s skipped on unknown", tc.op)
			}
			if _, skip := eval(tc.op, tc.left+1, true); skip {
				t.Errorf("%s skipped the other arm", tc.op)
			}
		}
	}
	for _, op := range []string{"/", "%", "-", "^^"} {
		want := op == "/" || op == "%"
		if p, k := contracts.BinaryFor(op), kernel.BinaryFor(op); p.Lazy || k.Lazy || p.DivisorFirst != want || k.DivisorFirst != want {
			t.Errorf("invalid order for %s", op)
		}
	}
}
