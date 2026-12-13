package lineage

import (
	"strings"
	"testing"
)

func TestFormSyntaxConditionalCases(t *testing.T) {
	tests := []struct {
		name string
		src  string
		ok   bool
	}{
		{"simple", `1?left#right\@`, true},
		{"nested-left", `FLAG?\@1?left#right\@#tail\@`, true},
		{"missing-question", `FLAG#right\@`, false},
		{"missing-sharp", `FLAG?left\@`, false},
		{"missing-close", `FLAG?left#right`, false},
		{"empty-condition", `?left#right\@`, false},
		{"unterminated-quote", `1?"left#right\@`, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			end, ok := formSyntaxConditionalDepth(test.src, 0, 0)
			if ok != test.ok || ok && end != len(test.src) {
				t.Fatalf("syntax end=%d ok=%v for %q", end, ok, test.src)
			}
		})
	}
	if _, ok := formSyntax(strings.Repeat("x", 4), 0, false); !ok {
		t.Fatal("plain syntax rejected")
	}
}

func TestFormSyntaxRejectsMalformedNestingAndSkipsQuotedDelimiter(t *testing.T) {
	prefix := strings.Repeat(`\@1?`, 3) + "value"
	if _, ok := formSyntax(prefix+strings.Repeat(`#value\@`, 3), 0, false); !ok {
		t.Fatal("valid nested syntax was rejected")
	}
	if _, ok := formSyntax(prefix+strings.Repeat(`#value\@`, 2), 0, false); ok {
		t.Fatal("unterminated nested syntax was accepted")
	}
	if _, ok := formDelimiterDepth(`A("?")?B`, 0, '?', 0); !ok {
		t.Fatal("quoted delimiter was not skipped")
	}
}

func TestFormConditionalCloseAndConstantSelection(t *testing.T) {
	if end, ok := formConditionalClose(`ignored\@`, 7); !ok || end != 9 {
		t.Fatalf("close end=%d ok=%v", end, ok)
	}
	for source, want := range map[string]struct {
		value int
		known bool
	}{"0": {0, true}, "1 + 1": {2, true}, "FLAG": {0, false}, "1 / 0": {0, false}} {
		value, known := formConstantCondition(source)
		if value != want.value || known != want.known {
			t.Errorf("constant %q = %d/%v, want %d/%v", source, value, known, want.value, want.known)
		}
	}
	v := evaluatedSourceVerifier{fact: "VALUE", strings: map[string]bool{}}
	if end, ok := v.form(`\@1?literal#{SETVAR("VALUE", 2)}\@`, 0, false); !ok || end == 0 {
		t.Fatal("constant selected branch was not accepted")
	}
	if _, ok := v.form(`\@FLAG?literal#{SETVAR("VALUE", 2)}\@`, 0, false); ok {
		t.Fatal("unknown branch effect was accepted")
	}
}

func TestMergeFormPendingUsesBranchIntersection(t *testing.T) {
	left := []RuntimeExpressionCallPreservationWitness{{Target: "SAFE"}, {Target: "LEFT"}}
	right := []RuntimeExpressionCallPreservationWitness{{Target: "SAFE"}, {Target: "RIGHT"}}
	merged := mergeFormPending(left, right)
	if len(merged) != 1 || merged[0].Target != "SAFE" {
		t.Fatalf("merged pending = %#v", merged)
	}
	if got := mergeFormPending(nil, right); len(got) != 0 {
		t.Fatalf("empty branch pending = %#v", got)
	}
}

func TestInactiveFormBranchSyntaxBoundaries(t *testing.T) {
	for _, test := range []struct {
		source        string
		quoted, valid bool
	}{
		{`text"tail`, true, true}, {`text`, true, false}, {`\\`, false, true}, {`\`, false, false},
		{"text\nmore", false, false}, {"text\rmore", false, false}, {"\x00", false, false},
		{`***`, false, false}, {`{1}`, false, true}, {`%"text"%`, false, true},
		{`{1 +}`, false, false}, {`{1`, false, false},
		{`\@1?{1}#%"x"%\@`, false, true}, {`\@1?{#right\@`, false, false}, {`\@1?left#{\@`, false, false},
	} {
		if _, ok := formSyntax(test.source, 0, test.quoted); ok != test.valid {
			t.Fatalf("%q: syntax=%v", test.source, ok)
		}
	}
	for _, source := range []string{`A)?B`, `A("unterminated)?B`, `A\`, `A\x?B`} {
		_, ok := formDelimiterDepth(source, 0, '?', 0)
		if ok != (source == `A\x?B`) {
			t.Fatalf("delimiter %q: %v", source, ok)
		}
	}
}
