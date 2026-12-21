package ir

import (
	"strings"
	"testing"
)

func TestLegacyComparableExpressionUsesSharedGrammar(t *testing.T) {
	for _, test := range []struct {
		source string
		want   bool
	}{
		{source: "1 + 2 * 3", want: true},
		{source: `VALUE:INDEX + FUNC(ARG, 2)`, want: true},
		{source: `COND ? "yes" # "no"`, want: true},
		{source: "0A", want: false},
		{source: "!!0", want: false},
		{source: "!~X", want: false},
		{source: "! +X", want: false},
		{source: "!(-1)", want: true},
		{source: "A+-1", want: true},
		{source: "++%+0!&0", want: false},
		{source: `@"{VALUE}" == "1"`, want: false},
	} {
		if got := legacyComparableExpression(test.source); got != test.want {
			t.Errorf("legacyComparableExpression(%q) = %t, want %t", test.source, got, test.want)
		}
	}
}

func TestLegacyParserKeepsQualifiedNamesButRejectsQualifiedCalls(t *testing.T) {
	if _, ok := parseLegacyExpr("A@B"); !ok {
		t.Fatal("qualified variable name was rejected")
	}
	if _, ok := parseLegacyExpr("A@A()"); ok {
		t.Fatal("qualified variable name was accepted as a call target")
	}
}

func TestLegacyParserRejectsInvalidNumericToken(t *testing.T) {
	if _, ok := parseLegacyExpr("0A"); ok {
		t.Fatal("legacy parser accepted an invalid numeric token")
	}
}

func TestArenaParserRejectsDeepMalformedExpressionWithoutPanic(t *testing.T) {
	for _, source := range []string{
		strings.Repeat("(", 512),
		strings.Repeat("!", 512),
		strings.Repeat("A(", 256),
		strings.Repeat("X?", 256),
	} {
		arena := NewExprArena()
		if id, ok := ParseExprInto(arena, source); ok || id != 0 {
			t.Fatalf("accepted malformed expression of length %d", len(source))
		}
	}
}

func FuzzParseExprIntoMatchesLegacy(f *testing.F) {
	for _, source := range []string{
		"1 + 2 * 3",
		"ABS(-1)",
		"GROTATE(-1)",
		"NOSUCH(1)",
		"COMMAND",
		`EXPR("bad")`,
		"VALUE:INDEX + FUNC(ARG, 2)",
		`COND ? "yes" # "no"`,
		"(-9223372036854775807 - 1)",
		"A0%#",
		"A@A()",
		"0x1p-1",
		"0b1e-1",
		string([]byte{0xc4, 'e'}),
		"\x00",
	} {
		f.Add(source)
	}
	f.Fuzz(func(t *testing.T, source string) {
		if !legacyComparableExpression(source) {
			return
		}
		legacy, legacyOK := parseLegacyExpr(source)
		arena := NewExprArena()
		id, arenaOK := ParseExprInto(arena, source)
		if legacyOK != arenaOK {
			t.Fatalf("parse result differs for %q: legacy=%t arena=%t", source, legacyOK, arenaOK)
		}
		if !legacyOK {
			return
		}
		legacyArena, legacyID := CompactExpression(legacy)
		if got, want := ExpressionSourceID(arena, id), ExpressionSourceID(legacyArena, legacyID); got != want {
			t.Fatalf("expression differs for %q: arena=%q legacy=%q", source, got, want)
		}
	})
}

func FuzzArenaSemanticsMatchesLegacyParse(f *testing.F) {
	for _, source := range []string{
		"X < 0 && VALUES:0 == 1",
		"FLAG ? FUNC(1 / MAYBE) # 1 / ZERO",
		`STRLEN("abc") == 3`,
		"OUTER(INNER(X), VALUES:INDEX)",
		"X < 0 && X >= 0",
		"X <= 1 || X > 1",
		"X >= 1 && X <= 2 && X != 1 && X != 2",
		"A:0 < 0 || A:0 >= 0",
		"!(X != 0)",
		"0%0?0#0",
		`"***" == "***"`,
		"!(X != 0) && X > 0",
		"!(!(X < 0 || X >= 0))",
	} {
		f.Add(source)
	}
	f.Fuzz(func(t *testing.T, source string) {
		if len(source) > 4096 || !legacyComparableExpression(source) {
			return
		}
		legacy, legacyOK := parseLegacyExpr(source)
		arena := NewExprArena()
		id, arenaOK := ParseExprInto(arena, source)
		if legacyOK != arenaOK || !legacyOK {
			return
		}
		legacyArena, legacyID := CompactExpression(legacy)
		constants := map[string]int{"X": 1, "FLAG": 0, "MAYBE": 1, "ZERO": 0, "INDEX": 0, "C": 0}
		got, gotOK := EvalConstID(arena, id, constants)
		want, wantOK := EvalConstID(legacyArena, legacyID, constants)
		if gotOK != wantOK || got != want {
			t.Fatalf("constant value differs for %q: direct=%d,%t legacy=%d,%t", source, got, gotOK, want, wantOK)
		}
	})
}
