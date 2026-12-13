package lineage

import "testing"

func TestRuntimeAssignmentMutationAndFormTarget(t *testing.T) {
	for _, test := range []struct {
		source string
		want   bool
	}{
		{"USER_Y = ABS(++USER_X)", true},
		{"USER_Y = ABS(USER_X)", false},
		{"USER_A:USER_CHANGE() = 1", true},
		{"USER_A:++USER_X = 1", true},
		{"USER_A:USER_X = 1", false},
		{"USER_Y = 1", false},
		{"USER_Y = BROKEN(", true},
	} {
		if got := RuntimeAssignmentMayMutate(test.source, NamePolicy{}, SyntaxPolicy{}); got != test.want {
			t.Errorf("%q mutates = %v, want %v", test.source, got, test.want)
		}
	}
	for _, test := range []struct {
		source string
		want   bool
	}{
		{"CALLFORM %USER_TARGET%", true},
		{"TRYCALLFORM %USER_TARGET%", true},
		{"CALLFORM %USER_TARGET%, USER_A:0, USER_X+1", true},
		{"CALLFORM %TOSTR(++USER_X)%", false},
		{"CALLFORM %USER_TARGET%, ++USER_X", false},
		{"CALLFORM %USER_TARGET%, USER_CHANGE()", false},
		{"CALLFORM %USER_TARGET% suffix", false},
		{"PRINTFORM %USER_TARGET%", false},
	} {
		if got := RuntimeSimpleFormCall(test.source, NamePolicy{}, SyntaxPolicy{}); got != test.want {
			t.Errorf("%q simple = %v, want %v", test.source, got, test.want)
		}
	}
}
