package flow

import (
	"testing"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestBuiltinProfileFiltersUnavailableCallable(t *testing.T) {
	policy := pkpolicy.NamePolicy{}
	for _, test := range []struct {
		engine string
		want   bool
	}{
		{engine: "common", want: true},
		{engine: "emuera-em", want: true},
		{engine: "emuera-1824", want: false},
	} {
		active, err := builtinProfile(Options{Engine: test.engine}, policy)
		if err != nil {
			t.Fatalf("%s: %v", test.engine, err)
		}
		if got := active["FORCE_BEGIN"]; got != test.want {
			t.Fatalf("%s: FORCE_BEGIN active=%t, want %t", test.engine, got, test.want)
		}
	}
	active, err := builtinProfile(Options{Engine: "emuera-1824", Builtins: map[string]bool{"FORCE_BEGIN": true}}, policy)
	if err != nil {
		t.Fatal(err)
	}
	if !active["FORCE_BEGIN"] {
		t.Fatal("explicit FORCE_BEGIN should remain active")
	}
}
