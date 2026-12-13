package syntax

import "testing"

func TestGuardedFormatFragmentsQuotedDelimiters(t *testing.T) {
	fragments, ok := GuardedFormatFragments(`%"100%"% {FUNC("}", 1)} \{literal\}`)
	if !ok || len(fragments) != 2 || fragments[0].Source != `"100%"` || !fragments[0].String || fragments[1].Source != `FUNC("}", 1)` || fragments[1].String {
		t.Fatalf("fragments = %#v, valid = %t", fragments, ok)
	}
}
