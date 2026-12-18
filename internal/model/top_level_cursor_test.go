package model

import (
	"testing"

	"github.com/prepaser/eracheck/internal/runtimelex"
)

func TestTopLevelCursorPreservesSpans(t *testing.T) {
	source := `A,(B,C),@"%TEXTR("A,B/C")%", D`
	cursor := NewTopLevelCursor(source)
	want := []string{"A", "(B,C)", `@"%TEXTR("A,B/C")%"`, " D"}
	for i, expected := range want {
		value, start, end, ok := cursor.Next()
		if !ok || value != expected || source[start:end] != expected {
			t.Fatalf("operand %d = %q [%d:%d], %v", i, value, start, end, ok)
		}
	}
	if _, _, _, ok := cursor.Next(); ok {
		t.Fatal("cursor yielded an extra operand")
	}
}

func TestTopLevelCursorDoesNotTreatTopLevelSpacedPercentAsModulo(t *testing.T) {
	source := "@\"a\u3000%\u3000b\", 1"
	cursor := NewTopLevelCursor(source)
	first, _, _, ok := cursor.Next()
	if !ok || first != source {
		t.Fatalf("first operand = %q, %v", first, ok)
	}
	if _, _, _, ok := cursor.Next(); ok {
		t.Fatal("malformed formatted string exposed a trailing operand")
	}
}

func TestTopLevelCursorDistinguishesCompactModuloFromClosingPercent(t *testing.T) {
	for _, test := range []struct {
		source, first string
	}{
		{`@"%TOSTR(N%2)%", 1`, `@"%TOSTR(N%2)%"`},
		{`@"%N%text", 1`, `@"%N%text"`},
		{`@"%STRLENS("\"")%", 1`, `@"%STRLENS("\"")%"`},
		{`@"{STRLENS("a,b")}", 1`, `@"{STRLENS("a,b")}"`},
		{`@"%STRLENS("\@")%", 1`, `@"%STRLENS("\@")%"`},
	} {
		cursor := NewTopLevelCursor(test.source)
		first, start, end, ok := cursor.Next()
		if !ok || first != test.first || test.source[start:end] != first {
			t.Fatalf("source %q first operand = %q, %v", test.source, first, ok)
		}
		second, start, end, ok := cursor.Next()
		if !ok || second != " 1" || test.source[start:end] != second {
			t.Fatalf("source %q second operand = %q, %v", test.source, second, ok)
		}
		if _, _, _, ok := cursor.Next(); ok {
			t.Fatalf("source %q has an extra operand", test.source)
		}
	}
}

func TestTopLevelCursorNestedFormattedOperands(t *testing.T) {
	source := `@"{STRLEN(@"{STRLEN("},")}")}", 1`
	cursor := NewTopLevelCursor(source)
	first, _, _, ok := cursor.Next()
	if !ok || first != `@"{STRLEN(@"{STRLEN("},")}")}"` {
		t.Fatalf("first operand = %q, %v", first, ok)
	}
	second, _, _, ok := cursor.Next()
	if !ok || second != " 1" {
		t.Fatalf("second operand = %q, %v", second, ok)
	}
}

func TestConditionalCursorBoundaryMatchesFormattedParser(t *testing.T) {
	for _, source := range []string{
		`\@1?left#right\@`,
		`\@1?left\@`,
		`\@FLAG?left \@0?inner#alt\@#right\@`,
		`\@STRLEN("?")?{STRLEN("\\@")},left#right\@`,
		`\@FLAG?%TOSTR(1%2)%#right\@`,
		`\@?missing#condition\@`,
		`\@1?missing-close`,
	} {
		want := formattedConditionalEndWithPolicy(source, 0, DefaultSyntaxPolicy())
		end, ok := runtimelex.FormattedConditionalEnd(source, 0, validCursorCondition)
		if ok != (want >= 0) || ok && end != want+1 {
			t.Errorf("%q: cursor=(%d, %t) parser=%d", source, end, ok, want)
		}
	}
}
