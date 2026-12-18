package runtimelex

import "testing"

func TestFormTargetArgumentBoundary(t *testing.T) {
	for _, name := range []string{
		`TARGET{STRCOUNT("}", "x")}`, `TARGET{4 % 3}`,
		`TARGET%TOSTR(5% 2)%`, `TARGET%TOSTR(1, "x")%`,
		`TARGET\@ ARG ? %TOSTR(1, "x")% # 2 \@`,
	} {
		_, end, ok := ParseFormTarget(name + ", 1")
		if !ok || end != len(name) {
			t.Errorf("ParseFormTarget(%q) ended at %d, ok=%v", name, end, ok)
		}
	}
}
