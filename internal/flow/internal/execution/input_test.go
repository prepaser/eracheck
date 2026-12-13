package execution

import (
	"slices"
	"testing"
)

func TestTimedInputOrderAndKinds(t *testing.T) {
	for _, test := range []struct {
		command       string
		valid, timed  bool
		stringDefault bool
	}{
		{"INPUT", true, false, false},
		{"ONEBINPUTS", true, false, true},
		{"TINPUT", true, true, false},
		{"TONEINPUTS", true, true, true},
		{"INPUTMOUSEKEY", false, false, false},
	} {
		plan := Input(test.command)
		if plan.Valid() != test.valid || plan.Timed() != test.timed || plan.StringInput() != test.stringDefault {
			t.Errorf("%s: input plan = %+v", test.command, plan)
		}
	}
	plan := Input("TINPUT")
	for _, test := range []struct {
		count int
		want  []int
	}{
		{2, []int{0, 1}},
		{4, []int{0, 1, 2, 3}},
		{5, []int{0, 1, 4, 2, 3}},
		{6, []int{0, 1, 4, 2, 3}},
	} {
		indexes, count := plan.ModernTimedIndexes(test.count)
		if !slices.Equal(indexes[:count], test.want) {
			t.Errorf("%d arguments: %v, want %v", test.count, indexes[:count], test.want)
		}
	}
}
