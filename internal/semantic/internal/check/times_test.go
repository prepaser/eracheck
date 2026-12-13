package check

import "testing"

func TestTimesFactorSyntax(t *testing.T) {
	for _, test := range []struct {
		source             string
		invariant          bool
		ignored, malformed bool
	}{
		{"2", true, false, false},
		{"2/0", true, true, false},
		{"2/USER_X", false, true, false},
		{"2,1/0", true, true, false},
		{"2junk", false, true, false},
		{"bad", false, false, true},
		{".", false, false, true},
		{"-.", false, false, true},
		{"1e.", false, false, true},
		{"1e-.FOO", false, false, true},
		{"(1/0)", true, false, true},
		{"-1.25e2", true, false, false},
		{"2E+1", false, false, true},
		{"2..3", true, false, true},
		{"2..3", false, false, false},
		{"2e309", true, false, false},
		{"2①", true, true, false},
	} {
		t.Run(test.source, func(t *testing.T) {
			ignored, malformed := timesFactorSyntax(test.source, test.invariant)
			if ignored != test.ignored || malformed != test.malformed {
				t.Fatalf("ignored=%v, malformed=%v; want %v, %v", ignored, malformed, test.ignored, test.malformed)
			}
		})
	}
}
