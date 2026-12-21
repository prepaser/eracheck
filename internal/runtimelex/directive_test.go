package runtimelex

import "testing"

func TestParseDirective(t *testing.T) {
	for _, test := range []struct {
		text string
		wide bool
		kind DirectiveKind
		arg  string
		ok   bool
	}{
		{"IF  FLAG", false, DirectiveIf, "FLAG", true},
		{"ELSEIF\tFLAG", false, DirectiveElseIf, "FLAG", true},
		{"IF\u3000FLAG", true, DirectiveIf, "FLAG", true},
		{"IF\u3000FLAG", false, 0, "", false},
		{"IF_DEBUG", false, DirectiveIfDebug, "", true},
		{"IF DEBUG", false, DirectiveIf, "DEBUG", true},
		{"IF_NDEBUG", false, DirectiveIfNDebug, "", true},
		{"IF FLAG OTHER", false, 0, "", false},
	} {
		d, ok := ParseDirective(test.text, test.wide)
		if ok != test.ok || ok && (d.Kind != test.kind || test.text[d.ArgStart:d.ArgEnd] != test.arg) {
			t.Errorf("ParseDirective(%q, %v) = %+v, %v", test.text, test.wide, d, ok)
		}
	}
}
