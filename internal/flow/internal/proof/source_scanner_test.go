package proof

import (
	"strings"
	"testing"
)

func TestEscapedIndexAndFormScanners(t *testing.T) {
	source := `"x\"+y" + OUT`
	expr, end, ok := abstractIndexExpression(source, 0)
	if !ok || expr != `"x\"+y"` || end != strings.Index(source, " + OUT") {
		t.Fatalf("abstractIndexExpression=%q, %d, %v", expr, end, ok)
	}

	for _, test := range []struct{ source, name, rest string }{
		{`TARGET{STRCOUNT("}", "x")}, 1`, `TARGET{STRCOUNT("}", "x")}`, ", 1"},
		{`TARGET{4 % 3}, 1`, `TARGET{4 % 3}`, ", 1"},
		{`TARGET%TOSTR(1, "x")%, 2`, `TARGET%TOSTR(1, "x")%`, ", 2"},
	} {
		name, rest := formNameParts(test.source)
		if name != test.name || rest != test.rest {
			t.Fatalf("formNameParts(%q)=%q, %q", test.source, name, rest)
		}
	}
}
