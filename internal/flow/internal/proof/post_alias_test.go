package proof

import "testing"

func TestCertifiedPostAliasesOnlyDefaultElement(t *testing.T) {
	for _, test := range []struct {
		fact, target string
		want         bool
	}{
		{"A", "$ARRAY:A:0", true}, {"$ARRAY:A:0", "A", true}, {"A", "$ARRAY:A:1", false}, {"A", "$ARRAY:A:9:0", false}, {"$ARRAY:A:0:0", "A", false}, {"A", "$ARRAY:B:0", false}, {"$ARRAY:CFLAG:0", "$ARRAY:CFLAG:0:0", true}, {"$ARRAY:CFLAG:0", "$ARRAY:CFLAG:1:1", false},
	} {
		if got := runtimeFactPostTargetsOverlap(test.fact, test.target); got != test.want {
			t.Errorf("post overlap %q, %q = %t, want %t", test.fact, test.target, got, test.want)
		}
	}
}
