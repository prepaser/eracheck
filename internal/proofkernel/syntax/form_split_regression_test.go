package syntax

import (
	"reflect"
	"testing"
)

func TestTopLevelSplitFormattedOperands(t *testing.T) {
	for _, test := range []struct {
		source string
		parts  []string
	}{
		{`@"{STRLEN("a,b")}", 3`, []string{`@"{STRLEN("a,b")}"`, ` 3`}},
		{`@"%TEXTR("A,B/C")%", D`, []string{`@"%TEXTR("A,B/C")%"`, ` D`}},
		{`@"%TOSTR(N%2)%", 1`, []string{`@"%TOSTR(N%2)%"`, ` 1`}},
		{`@"%STRLENS("\"")%", 1`, []string{`@"%STRLENS("\"")%"`, ` 1`}},
		{`@"\@ ARG ? a,b # c \@", D`, []string{`@"\@ ARG ? a,b # c \@"`, ` D`}},
		{`@"\@1?outer \@0?"quoted,comma"#alt\@ inner #end\@", D`, []string{`@"\@1?outer \@0?"quoted,comma"#alt\@ inner #end\@"`, ` D`}},
		{`\@1?outer \@0?inner,comma#alt\@ #end\@, D`, []string{`\@1?outer \@0?inner,comma#alt\@ #end\@`, ` D`}},
		{`@"{STRLEN(@"{STRLEN("},")}")}", 1`, []string{`@"{STRLEN(@"{STRLEN("},")}")}"`, ` 1`}},
	} {
		got, ok := SplitTopLevel(test.source)
		if !ok || !reflect.DeepEqual(got, test.parts) {
			t.Errorf("strict %q: got %q, valid %t, want %q", test.source, got, ok, test.parts)
		}
		if got := SplitSourceTopLevel(test.source, ','); !reflect.DeepEqual(got, test.parts) {
			t.Errorf("source %q: got %q, want %q", test.source, got, test.parts)
		}
	}
	for _, source := range []string{`@"%STRLENS("a,b")`, `@"{STRLEN("a,b")`, `A,(B,C`} {
		if got, ok := SplitTopLevel(source); ok {
			t.Errorf("malformed %q accepted as %q", source, got)
		}
	}
}

func TestFormattedOperandsDoNotExposeDelimiters(t *testing.T) {
	if got := TopLevelEqual(`@"{STRLEN("x=y")}" = 3`); got != len(`@"{STRLEN("x=y")}" `) {
		t.Fatalf("equal at %d", got)
	}
	if left, right, ok := SplitRange(`@"{STRLEN("a TO b")}" TO 3`); !ok || left != `@"{STRLEN("a TO b")}"` || right != "3" {
		t.Fatalf("range = %q, %q, %v", left, right, ok)
	}
	if left, right, ok := SplitRange("1　TO　3"); !ok || left != "1" || right != "3" {
		t.Fatalf("full-width range = %q, %q, %v", left, right, ok)
	}
	for _, test := range []struct{ source, left, right string }{
		{"X++TO(3)", "X++", "(3)"},
		{"X--TO-3", "X--", "-3"},
		{"1 TO+3", "1", "+3"},
		{"1 TO!0", "1", "!0"},
		{"1 TO~0", "1", "~0"},
	} {
		left, right, ok := SplitRange(test.source)
		if !ok || left != test.left || right != test.right {
			t.Errorf("range %q = %q, %q, %v", test.source, left, right, ok)
		}
	}
}

func TestUnquotedConditionalDoesNotExposeCommas(t *testing.T) {
	source := `A,\@1?x,y#z\@,B`
	want := []string{"A", `\@1?x,y#z\@`, "B"}
	if parts, ok := SplitTopLevel(source); !ok || !reflect.DeepEqual(parts, want) {
		t.Fatalf("conditional split = %q, valid = %v", parts, ok)
	}
	if got := SplitSourceTopLevel(source, ','); !reflect.DeepEqual(got, want) {
		t.Fatalf("conditional split = %q, want %q", got, want)
	}
}
