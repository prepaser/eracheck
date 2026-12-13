package lineage

import "testing"

func TestQualifiedStorageTargetUsesFunctionNamePolicy(t *testing.T) {
	names := NamePolicy{Variables: NameMatchExact, Functions: NameMatchFold, Labels: NameMatchExact, Configured: true}
	for _, test := range []struct {
		left, right string
		match       bool
	}{
		{"LOCAL@other:0", "LOCAL@OTHER:0", true},
		{"LOCAL@other", "LOCAL@OTHER", true},
		{"local@other", "LOCAL@OTHER", false},
		{"LOCAL@other:1", "LOCAL@OTHER:0", false},
		{"USER_N@other", "USER_N@OTHER", false},
	} {
		if got := sameRuntimeStorageTarget(test.left, test.right, names); got != test.match {
			t.Errorf("sameRuntimeStorageTarget(%q, %q) = %t, want %t", test.left, test.right, got, test.match)
		}
	}
}
