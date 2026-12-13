package integration

import (
	"fmt"
	"testing"
)

func TestHeaderFoldFailuresPrecedeNonconstantRejection(t *testing.T) {
	for _, test := range []struct {
		source, want string
	}{
		{"RAND(USER_N+1/0)", "division or remainder by zero"},
		{"USER_N+1/0", "division or remainder by zero"},
		{"USER_N+SQRT(-1)", "argument 1 cannot be negative"},
		{"RAND(USER_N+1)", "not a compile-time term"},
		{"USER_N/0", "not a compile-time term"},
		{"USER_N+SQRT(-1)+1/0", "argument 1 cannot be negative"},
		{"USER_N+1/0+SQRT(-1)", "division or remainder by zero"},
	} {
		t.Run(test.source, func(t *testing.T) {
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
				"global.erh": "#DIM USER_N=2\n",
				"main.erb":   fmt.Sprintf("@FIRST(ARG=%s)\nRETURN\n@MAIN\nRETURN\n", test.source),
			})
			if !hasDefaultErrorAt(result, 1, test.want) {
				t.Fatalf("wanted %q: %#v", test.want, result.Candidates)
			}
		})
	}
}

func TestFormalSelectorDoesNotInvokeNonfoldableDivision(t *testing.T) {
	for _, test := range []struct {
		source string
		fault  bool
	}{{"USER_N/0", false}, {"1/0", true}} {
		t.Run(test.source, func(t *testing.T) {
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
				"global.erh": "#DIM USER_N=2\n",
				"main.erb":   fmt.Sprintf("@FIRST(ARG:(%s))\nRETURN\n@MAIN\nRETURN\n", test.source),
			})
			if got := hasDefaultErrorAt(result, 1, "division or remainder by zero"); got != test.fault {
				t.Fatalf("fault=%v, want %v: %#v", got, test.fault, result.Candidates)
			}
		})
	}
}
