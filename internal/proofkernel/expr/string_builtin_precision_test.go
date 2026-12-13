package expr

import "testing"

func TestExactReplaceLiteralPrecision(t *testing.T) {
	tests := []struct {
		name, source, pattern, replacement, want string
		ok                                       bool
	}{
		{"plain", "abcabc", "ab", "X", "XcXc", true},
		{"empty-pattern", "abc", "", "X", "", false},
		{"regex-metachar", "abc", ".", "X", "", false},
		{"escape", "abc", `\\`, "X", "", false},
		{"replacement-substitution", "abc", "a", "$1", "", false},
		{"unicode-pattern", "漢字漢", "漢", "語", "語字語", true},
		{"supplementary-pattern", "A🜁B🜁", "🜁", "x", "AxBx", true},
		{"combining-pattern", "e\u0301e", "e\u0301", "é", "ée", true},
		{"invalid-source-utf8", "\xffa", "a", "X", "", false},
		{"invalid-pattern-utf8", "abc", "\xff", "X", "", false},
		{"invalid-replacement-utf8", "abc", "a", "\xff", "", false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, ok := ExactReplaceLiteral(test.source, test.pattern, test.replacement)
			if ok != test.ok || ok && got != test.want {
				t.Fatalf("got %q, %t", got, ok)
			}
		})
	}
}

func TestExplicitAlignmentDomain(t *testing.T) {
	for _, value := range []string{"LEFT", "CENTER", "RIGHT", " CENTER "} {
		if _, ok := ExplicitAlignment(value); !ok {
			t.Fatalf("alignment %q rejected", value)
		}
	}
	for _, value := range []string{"", "MIDDLE", "JUSTIFY", "LEFTX", "left", " center "} {
		if _, ok := ExplicitAlignment(value); ok {
			t.Fatalf("alignment %q accepted", value)
		}
	}
}
