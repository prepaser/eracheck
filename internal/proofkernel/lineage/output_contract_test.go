package lineage

import "testing"

func TestOutputWaitVariants(t *testing.T) {
	for _, test := range []struct {
		command string
		wait    bool
	}{
		{"PRINTV", false},
		{"PRINTVL", false},
		{"PRINTVW", true},
		{"PRINTVN", true},
		{"PRINTFORMW", true},
		{"PRINTFORMN", true},
		{"PRINTSINGLEV", false},
		{"PRINT_UNKNOWNW", false},
	} {
		if got := runtimeOutputWait(test.command); got != test.wait {
			t.Errorf("%s wait = %t, want %t", test.command, got, test.wait)
		}
	}
}
