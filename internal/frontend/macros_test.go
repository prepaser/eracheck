package frontend

import "testing"

func TestMacroDeclaration(t *testing.T) {
	name, value, ok := MacroDeclaration("#DEFINE\tNAME  value with spaces")
	if !ok || name != "NAME" || value != "value with spaces" {
		t.Fatalf("declaration = %q, %q, %v", name, value, ok)
	}
	if _, _, ok := MacroDeclaration("#DEFINE NAME($1) value"); ok {
		t.Fatal("function-like macro declaration was accepted")
	}
	name, value, ok = MacroDeclaration("#DEFINE 😀 1 + 1")
	if !ok || name != "😀" || value != "1 + 1" {
		t.Fatalf("symbol macro declaration = %q, %q, %v", name, value, ok)
	}
	for _, source := range []string{"#DEFINE BROKEN 'foo", "#DEFINE BROKEN \"foo"} {
		if _, _, ok := MacroDeclaration(source); ok {
			t.Fatalf("malformed macro replacement was accepted: %q", source)
		}
	}
	if _, _, ok := MacroDeclaration(`#DEFINE VALID 1 + 1`); !ok {
		t.Fatal("valid multi-token macro replacement was rejected")
	}
}

func TestMacroReplacementFormattedLiteralIsOpaque(t *testing.T) {
	macros := map[string]string{"F": `@"%FN("X", MAC)%"`, "MAC": "1"}
	got, cyclic, changed := ExpandMacros("CALL F", macros)
	if got != `CALL @"%FN("X", MAC)%"` || cyclic || !changed {
		t.Fatalf("formatted replacement = %q, %t, %t", got, cyclic, changed)
	}
}

func TestExpandMacros(t *testing.T) {
	macros := map[string]string{"TARGET": "VALUE", "시간대": "TIME"}
	got, cyclic, changed := ExpandMacros(`CALL TARGET, TARGETED, "TARGET", 시간대`, macros)
	if got != `CALL VALUE, TARGETED, "TARGET", TIME` || cyclic || !changed {
		t.Fatalf("expansion = %q, %v, %v", got, cyclic, changed)
	}
	if got, cyclic, _ := ExpandMacros("CALL A", map[string]string{"A": "B", "B": "A"}); got != "CALL A" || !cyclic {
		t.Fatalf("cycle = %q, %v", got, cyclic)
	}
	if got, cyclic, _ := ExpandMacros(`CALL "TARGET \" NEXT", TARGET`, map[string]string{"TARGET": "NEXT", "NEXT": "OK"}); got != `CALL "TARGET \" NEXT", OK` || cyclic {
		t.Fatalf("escaped-quote expansion = %q, %v", got, cyclic)
	}
	if got, _, _ := ExpandMacros("CALL A", map[string]string{"CALL": "JUMP", "A": "B"}); got != "CALL B" {
		t.Fatalf("command token expanded: %q", got)
	}
	if got, _, _ := ExpandMacros("A = A", map[string]string{"A": "B"}); got != "B = B" {
		t.Fatalf("assignment target expansion = %q", got)
	}
}

func TestMacroDeclarationUsesNativeLexicalRules(t *testing.T) {
	for _, test := range []struct {
		line, name, value string
		valid             bool
	}{
		{`#DEFINE USER_M+1`, "USER_M", "+1", true},
		{`#DEFINE USER_M-1`, "USER_M", "-1", true},
		{`#DEFINE USER_M(1)`, "", "", false},
		{`#DEFINE USER_M 0b1`, "USER_M", "0b1", true},
		{`#DEFINE USER_M 0b2`, "", "", false},
		{`#DEFINE USER_M 0b1012`, "", "", false},
		{`#DEFINE USER_M 9223372036854775807`, "USER_M", "9223372036854775807", true},
		{`#DEFINE USER_M 9223372036854775808`, "", "", false},
		{`#DEFINE USER_M )+(`, "USER_M", ")+(", true},
		{`#DEFINE USER_M )+`, "", "", false},
		{`#DEFINE USER_F @"{STRLENS("}")}"`, "USER_F", `@"{STRLENS("}")}"`, true},
		{`#DEFINE USER_F @"{STRLENS("{")}"`, "USER_F", `@"{STRLENS("{")}"`, true},
		{`#DEFINE USER_F @"{STRLENS("$")}"`, "USER_F", `@"{STRLENS("$")}"`, true},
		{`#DEFINE USER_F @"{0b2}"`, "", "", false},
		{`#DEFINE USER_F \@ 1 ? yes # no \@`, "USER_F", `\@ 1 ? yes # no \@`, true},
		{`#DEFINE USER_F \@ 1+ ? yes # no \@`, "USER_F", `\@ 1+ ? yes # no \@`, true},
		{`#DEFINE USER_F @"\@ 1+ ? yes # no \@"`, "USER_F", `@"\@ 1+ ? yes # no \@"`, true},
		{`#DEFINE USER_F \@ 0b2+ ? yes # no \@`, "", "", false},
		{`#DEFINE USER_F \@ 1+ ? yes # no`, "", "", false},
		{`#DEFINE USER_M 0x1p8000000000000000`, "USER_M", "0x1p8000000000000000", true},
		{`#DEFINE USER_M 0x1pFFFFFFFFFFFFFFFF`, "USER_M", "0x1pFFFFFFFFFFFFFFFF", true},
		{`#DEFINE USER_M 0x1p10000000000000000`, "", "", false},
		{"#DEFINE USER_X\x01 0", "USER_X\x01", "0", true},
		{`#DEFINE USER_M 1𝟘`, "USER_M", `1𝟘`, true},
		{`#DEFINE USER_M 0x1𝟘`, "USER_M", `0x1𝟘`, true},
		{`#DEFINE USER_M 0b1𝟘`, "USER_M", `0b1𝟘`, true},
		{`#DEFINE USER_M 1١`, "", "", false},
		{`#DEFINE USER_M 4611686018427387903p1`, "USER_M", `4611686018427387903p1`, true},
		{`#DEFINE USER_M 0x4000000000000000p1`, "USER_M", `0x4000000000000000p1`, true},
		{`#DEFINE USER_M 4611686018427388928p1`, "", "", false},
		{`#DEFINE USER_M \@1? a@b \@`, "USER_M", `\@1? a@b \@`, true},
	} {
		name, value, ok := MacroDeclaration(test.line)
		if ok != test.valid || name != test.name || value != test.value {
			t.Errorf("%q = %q, %q, %t", test.line, name, value, ok)
		}
	}
}
