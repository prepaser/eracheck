package model

import "testing"

func TestSplitCaseRangeRecognizesSeparator(t *testing.T) {
	for _, test := range []struct {
		source, left, right string
		ok                  bool
	}{
		{`1 TO 3`, "1", "3", true},
		{`(1)TO(3)`, "(1)", "(3)", true},
		{`X++ TO (3)`, "X++", "(3)", true},
		{`X++TO(3)`, "X++", "(3)", true},
		{`X--TO-3`, "X--", "-3", true},
		{`1 TO+3`, "1", "+3", true},
		{`1 TO!0`, "1", "!0", true},
		{`1 TO~0`, "1", "~0", true},
		{`"a"TO"z"`, `"a"`, `"z"`, true},
		{`1+TO+3`, "", "", false},
		{`1TO 3`, "", "", false},
		{`1 TO3`, "", "", false},
		{`"A TO B"`, "", "", false},
		{`1 TO 2 TO 3`, "", "", false},
	} {
		left, right, ok := SplitCaseRange(test.source)
		if left != test.left || right != test.right || ok != test.ok {
			t.Errorf("SplitCaseRange(%q) = %q, %q, %t", test.source, left, right, ok)
		}
	}
}

func TestSplitCaseRangeUsesSyntaxPolicy(t *testing.T) {
	source := "1\u3000TO\u30003"
	left, right, ok := SplitCaseRange(source)
	if !ok || left != "1" || right != "3" {
		t.Fatalf("default SplitCaseRange = %q, %q, %t", left, right, ok)
	}
	policy := DefaultSyntaxPolicy()
	policy.AllowFullWidthSpace = false
	if _, _, ok := SplitCaseRangeWithPolicy(source, policy); ok {
		t.Fatal("strict SplitCaseRange accepted full-width separator")
	}
	policy = DefaultSyntaxPolicy()
	policy.CaseSensitive = true
	if _, _, ok := SplitCaseRangeWithPolicy("1 to 3", policy); ok {
		t.Fatal("case-sensitive SplitCaseRange accepted lowercase keyword")
	}
}
