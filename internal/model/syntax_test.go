package model

import (
	"slices"
	"strings"
	"testing"
)

func TestSyntaxCursorSpans(t *testing.T) {
	source := "  PRINTFORM \"한글;값\", TARGET:1 ; comment"
	cursor := NewSyntaxCursor(source)
	var tokens []SyntaxToken
	for {
		token, ok := cursor.Next()
		if !ok {
			break
		}
		tokens = append(tokens, token)
	}
	if len(tokens) != 6 || tokens[1].Kind != TokenString || tokens[1].Text != `"한글;값"` {
		t.Fatalf("tokens = %#v", tokens)
	}
	for i, token := range tokens {
		if token.Width <= 0 || token.Byte < 0 || token.Byte+token.Width > len(source) ||
			source[token.Byte:token.Byte+token.Width] != token.Text {
			t.Fatalf("token %d has invalid span: %#v", i, token)
		}
		if i > 0 && tokens[i-1].Byte+tokens[i-1].Width > token.Byte {
			t.Fatalf("tokens overlap: %#v %#v", tokens[i-1], token)
		}
	}
}

func TestFormattedPrintPreservesSemicolons(t *testing.T) {
	for _, command := range []string{"PRINTFORML", "PRINTPLAINFORM", "PRINTSINGLEFORM", "DEBUGPRINTFORM", "DATAFORM", "RETURNFORM", "STRLENFORM"} {
		source := command + ` text;{1/0}`
		statement := ParseStatement(source)
		if statement.Text != source || statement.Operands != `text;{1/0}` {
			t.Errorf("%s lost its operand: %#v", command, statement)
		}
	}
	for _, command := range []string{"PRINTV", "PRINTFORMS", "PRINTSINGLEFORMS"} {
		if got := ParseStatement(command + ` 1; comment`).Operands; got != "1" {
			t.Errorf("%s expression comment was not trimmed: %q", command, got)
		}
	}
	for _, command := range []string{"PRINTL", "PRINTFORML"} {
		statement := ParseStatement(command + `;{1/0}`)
		if statement.Command != command || statement.Operands != `{1/0}` {
			t.Errorf("%s immediate separator: %#v", command, statement)
		}
		if got := ParseStatement(command + ` ;{1/0}`).Operands; got != `;{1/0}` {
			t.Errorf("%s literal separator: %q", command, got)
		}
	}
}

func TestBracketDirectiveRequiresAdjacentCommand(t *testing.T) {
	if got := ParseStatement("[IF FEATURE]"); got.Kind != StatementDirective || got.Command != "IF" {
		t.Fatalf("normal bracket directive = %#v", got)
	}
	if got := ParseStatement("[ IF FEATURE ]"); got.Kind != StatementEmpty {
		t.Fatalf("spaced bracket directive was accepted: %#v", got)
	}
}

func TestParseStatement(t *testing.T) {
	tests := []struct {
		source  string
		kind    StatementKind
		command string
		target  string
	}{
		{"@MAIN", StatementFunction, "", ""},
		{"$LABEL", StatementLabel, "", ""},
		{"#DEFINE NAME 1", StatementDirective, "#DEFINE", ""},
		{"[SKIPSTART]", StatementDirective, "SKIPSTART", ""},
		{"CALL TARGET, 1", StatementCommand, "CALL", "TARGET"},
	}
	for _, test := range tests {
		got := ParseStatement(test.source)
		if got.Kind != test.kind || got.Command != test.command || got.Target != test.target {
			t.Errorf("ParseStatement(%q) = %#v", test.source, got)
		}
	}
	if got := ParseStatement("PRINTV " + strings.Repeat("0,", 32767) + "1").TokenCount; got != 65535 {
		t.Errorf("token count at 65536 tokens = %d, want 65535", got)
	}
}

func TestNativeBracketDirectivePreservesCase(t *testing.T) {
	if got := ParseStatement("[IF_DEBUG]"); got.Command != "IF_DEBUG" {
		t.Fatalf("uppercase directive = %#v", got)
	}
	if got := ParseStatement("[if_debug]"); got.Command != "if_debug" {
		t.Fatalf("lowercase directive = %#v", got)
	}
}

func TestWhitespaceFieldHelpers(t *testing.T) {
	const source = "  One\t둘  THREE "
	if got := WhitespaceFieldCount(source); got != 3 {
		t.Fatalf("field count = %d, want 3", got)
	}
	if !FirstWhitespaceFieldEqualFold(source, "one") || FirstWhitespaceFieldEqualFold("", "one") {
		t.Fatal("first-field comparison disagrees with source")
	}
	if got := CompactWhitespaceFields(source); got != "One둘THREE" {
		t.Fatalf("compact fields = %q", got)
	}
}

func TestParseStatementSemicolonPolicy(t *testing.T) {
	plain := ParseStatement("PRINT foo;bar ; comment")
	if plain.Operands != "foo;bar ; comment" || plain.Text != "PRINT foo;bar ; comment" {
		t.Fatalf("plain print = %#v", plain)
	}
	numeric := ParseStatement("IF 1; comment")
	if numeric.Operands != "1" || numeric.Text != "IF 1" {
		t.Fatalf("numeric comment = %#v", numeric)
	}
	assignment := ParseStatement(`FORM_TEXT '= "foo;{CALL()}" ; comment`)
	if assignment.Operands != `'= "foo;{CALL()}"` || assignment.Text != `FORM_TEXT '= "foo;{CALL()}"` {
		t.Fatalf("string assignment = %#v", assignment)
	}
}

func TestSourceMarkersRespectProfileDebugAndQuotes(t *testing.T) {
	tests := []struct {
		name   string
		policy SyntaxPolicy
		source string
		want   string
		ambig  bool
	}{
		{"legacy bang", SyntaxPolicy{Markers: SourceMarkersLegacy}, ";!;IF 1 / 0", "   IF 1 / 0", false},
		{"legacy modern marker", SyntaxPolicy{Markers: SourceMarkersLegacy}, ";^;IF 1 / 0", ";^;IF 1 / 0", false},
		{"modern modern marker", SyntaxPolicy{Markers: SourceMarkersModern}, ";^;IF 1 / 0", "   IF 1 / 0", false},
		{"debug disabled", SyntaxPolicy{Markers: SourceMarkersModern}, ";#;IF 1 / 0", ";#;IF 1 / 0", false},
		{"debug enabled", SyntaxPolicy{Markers: SourceMarkersModern, Debug: true}, ";#;IF 1 / 0", "   IF 1 / 0", false},
		{"common modern marker", SyntaxPolicy{Markers: SourceMarkersCommon}, ";^;IF 1 / 0", ";^;IF 1 / 0", true},
		{"quoted", SyntaxPolicy{Markers: SourceMarkersModern, Debug: true}, `PRINT "a;!;b;#;c;^;d"`, `PRINT "a;!;b;#;c;^;d"`, false},
		{"inline bang", SyntaxPolicy{Markers: SourceMarkersModern}, "IF 1 ;!; / 0", "IF 1     / 0", false},
		{"inline modern remains comment", SyntaxPolicy{Markers: SourceMarkersModern}, "IF 1 ;^; / 0", "IF 1 ;^; / 0", false},
	}
	for _, test := range tests {
		got, ambiguous, changed := NormalizeSourceMarkers(test.source, test.policy)
		if got != test.want || ambiguous != test.ambig || changed != (got != test.source) {
			t.Errorf("%s: NormalizeSourceMarkers() = %q, %v, %v", test.name, got, ambiguous, changed)
		}
	}
}

func TestParseStatementUsesActiveSourceMarkers(t *testing.T) {
	policy := SyntaxPolicy{Markers: SourceMarkersModern, Debug: true}
	if got := ParseStatementWithPolicy(";!;IF 1 / 0", policy); got.Command != "IF" || got.Operands != "1 / 0" {
		t.Fatalf("leading marker statement = %#v", got)
	}
	if got := ParseStatementWithPolicy("IF 1 ;!; / 0", policy); got.Command != "IF" || got.Operands != "1 ;!; / 0" {
		t.Fatalf("inline marker statement = %#v", got)
	}
	if got := ParseStatementWithPolicy(`PRINT "a;!;b"`, policy); got.Operands != `"a;!;b"` {
		t.Fatalf("quoted marker statement = %#v", got)
	}
	if got := ParseStatementWithPolicy("PRINTL a;!;b", policy); got.Operands != "a;!;b" {
		t.Fatalf("raw print marker statement = %#v", got)
	}
}

func TestSourceHasAmbiguousMarkersScansEachPhysicalLine(t *testing.T) {
	if !SourceHasAmbiguousMarkers("@MAIN\n;^;IF 1 / 0\n", SyntaxPolicy{Markers: SourceMarkersCommon}) {
		t.Fatal("modern-only marker on a later line was not marked ambiguous")
	}
}

func TestExpressionCursorEvaluatesInlineExecutableMarker(t *testing.T) {
	store := NewExprStore()
	policy := SyntaxPolicy{AllowFullWidthSpace: true, Markers: SourceMarkersModern}
	if _, ok := ParseExpressionWithPolicy(&store, "1 ;!; / 0", policy); !ok {
		t.Fatal("inline executable marker prevented expression parsing")
	}
}

func TestParseStatementFormattedStringSpans(t *testing.T) {
	for _, source := range []string{
		`CALL F, @"{STRLENS("a;b")}", 1`,
		`CALL F, @"%STRLENS("\@")%", 1`,
	} {
		got := ParseStatement(source)
		if got.Command != "CALL" || got.Target != "F" || got.Text != source || got.Operands != source[len("CALL "):] {
			t.Errorf("ParseStatement(%q) = %#v", source, got)
		}
	}
}

func TestParseStatementPreservesMalformedFormattedString(t *testing.T) {
	source := `CALL F, @"{1"`
	got := ParseStatement(source)
	if got.Text != source || got.Operands != source[len("CALL "):] {
		t.Fatalf("ParseStatement(%q) = %#v", source, got)
	}
}

func TestFormattedStringEndRejectsUnclosedNestedExpressions(t *testing.T) {
	for _, source := range []string{`@"{1"`, `@"%STRLENS("a")"`, `@"%1 % 2%"`, `@"\@1"`} {
		if got := formattedStringEnd(source, 0); got >= 0 {
			t.Errorf("formattedStringEnd(%q) = %d, want malformed", source, got)
		}
	}
}

func TestFormattedInterpolationNestedStrings(t *testing.T) {
	source := `@"%USER_OUTER(@"x%USER_INNER(@"%USER_TEXT%", 1)%y", "z", )%"`
	if got := formattedStringEnd(source, 0); got != len(source)-1 {
		t.Fatalf("formattedStringEnd(%q) = %d", source, got)
	}
	if got := formattedStringEnd(strings.TrimSuffix(source, `%"`), 0); got >= 0 {
		t.Fatalf("unclosed interpolation accepted at %d", got)
	}
	deep := `@"x"`
	for range 64 {
		deep = `@"%F(` + deep + `)%"`
	}
	if got := formattedStringEnd(deep, 0); got >= 0 {
		t.Fatalf("excessively nested interpolation accepted at %d", got)
	}
}

func TestFormattedStringEndAcceptsNativeSingleBranchConditional(t *testing.T) {
	source := `@"\@1?left\@"`
	if got := formattedStringEnd(source, 0); got != len(source)-1 {
		t.Fatalf("formattedStringEnd(%q) = %d", source, got)
	}
	nested := `@"\@1?\@2?left#middle\@#right\@"`
	if got := formattedStringEnd(nested, 0); got != len(nested)-1 {
		t.Fatalf("formattedStringEnd(%q) = %d", nested, got)
	}
}

func TestFormattedStringEndRejectsInvalidSingleBranchCondition(t *testing.T) {
	for _, source := range []string{`@"\@?left\@"`, `@"\@1+?left\@"`, `@"\@1?left@"`} {
		if got := formattedStringEnd(source, 0); got >= 0 {
			t.Fatalf("formattedStringEnd(%q) = %d", source, got)
		}
	}
}

func TestFormattedStringEndRejectsMalformedShortConditionalBranches(t *testing.T) {
	for _, source := range []string{
		`@"\@1?\@2?left#right\@"`,
	} {
		if got := formattedStringEnd(source, 0); got >= 0 {
			t.Fatalf("formattedStringEnd(%q) = %d", source, got)
		}
	}
}

func TestFormattedStringEndUsesMarkerPolicyInCondition(t *testing.T) {
	source := `@"\@1 ;#; + 2?left\@"`
	policy := SyntaxPolicy{AllowFullWidthSpace: true, Markers: SourceMarkersModern, Debug: true}
	if got := formattedStringEndWithPolicy(source, 0, policy); got != len(source)-1 {
		t.Fatalf("formattedStringEndWithPolicy(%q) = %d", source, got)
	}
}

func TestStructuredPrintCommandsStopAtSemicolon(t *testing.T) {
	for _, test := range []struct {
		source, text, operands string
	}{
		{`PRINTBUTTON "label", 1 ; comment`, `PRINTBUTTON "label", 1`, `"label", 1`},
		{`PRINTCPERLINE 1 / 0 ; comment`, `PRINTCPERLINE 1 / 0`, `1 / 0`},
	} {
		got := ParseStatement(test.source)
		if got.Text != test.text || got.Operands != test.operands {
			t.Errorf("ParseStatement(%q) = %#v", test.source, got)
		}
	}
}

func TestSyntaxPolicyRejectsFullWidthSpace(t *testing.T) {
	policy := DefaultSyntaxPolicy()
	policy.AllowFullWidthSpace = false
	if got := TrimSyntaxSpace("\u3000VALUE\u3000", policy); got != "\u3000VALUE\u3000" {
		t.Fatalf("strict trim = %q", got)
	}
	cursor := NewWhitespaceFieldCursorWithPolicy("A\u3000B", policy)
	field, _, _, ok := cursor.Next()
	if !ok || field != "A\u3000B" {
		t.Fatalf("strict field = %q, %v", field, ok)
	}
}

func TestSyntaxSpaceMatchesRuntimeLexicalSet(t *testing.T) {
	for _, test := range []struct {
		run  rune
		want bool
	}{
		{' ', true}, {'\t', true}, {'\u3000', true}, {'\u00a0', false}, {'\n', false}, {'\r', false},
	} {
		if got := IsSyntaxSpace(test.run); got != test.want {
			t.Errorf("IsSyntaxSpace(%U) = %v, want %v", test.run, got, test.want)
		}
	}
	if got := ParseStatement("IF\u00a01 / 0"); got.Command != "IF\u00a01" {
		t.Fatalf("NBSP command boundary = %#v", got)
	}
}

func TestNamePolicyPreservesRuntimeIdentifierWhitespace(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchExact}
	got, ok := policy.Normalize(NameVariables, "A\u00a0B")
	if !ok || got != "A\u00a0B" {
		t.Fatalf("identifier normalization = %q, %v", got, ok)
	}
}

func TestDeclarationModifierUsesVariableCasePolicy(t *testing.T) {
	declaration := ParseDeclarationWithPolicy("#DIM const", SyntaxPolicy{CaseSensitive: true})
	if declaration.Modifiers != 0 || declaration.Name != "const" {
		t.Fatalf("exact declaration = %#v", declaration)
	}
	declaration = ParseDeclarationWithPolicy("#DIM const", DefaultSyntaxPolicy())
	if !declaration.Has(DeclarationConst) || declaration.Name != "" {
		t.Fatalf("folded declaration = %#v", declaration)
	}
}

func FuzzSyntaxCursorParity(f *testing.F) {
	for _, source := range []string{
		`PRINTV VALUE:1`, `CALL FUNC("a;b", @"%VALUE%") ; ignored`,
		"한글 함수(값)", string([]byte{0xff, ' ', ';'}),
	} {
		f.Add(source)
	}
	f.Fuzz(func(t *testing.T, source string) {
		if len(source) > 4096 {
			t.Skip()
		}
		cursor := NewSyntaxCursor(source)
		at := 0
		for {
			token, next, ok := NextSyntaxToken(source, at)
			assertSyntaxCursorParity(t, &cursor, at, token, ok)
			if !ok {
				return
			}
			assertSyntaxTokenSpan(t, source, at, next, token)
			at = next
		}
	})
}

func assertSyntaxCursorParity(t *testing.T, cursor *SyntaxCursor, at int, want SyntaxToken, wantOK bool) {
	t.Helper()
	got, gotOK := cursor.Next()
	if gotOK != wantOK || gotOK && got != want {
		t.Fatalf("cursor mismatch at %d: token=%#v/%t cursor=%#v/%t", at, want, wantOK, got, gotOK)
	}
}

func assertSyntaxTokenSpan(t *testing.T, source string, at, next int, token SyntaxToken) {
	t.Helper()
	if next <= at || next > len(source) || token.Width <= 0 ||
		source[token.Byte:token.Byte+token.Width] != token.Text {
		t.Fatalf("invalid token %#v at %d", token, at)
	}
}

func FuzzWhitespaceFieldCursorParity(f *testing.F) {
	for _, source := range []string{
		"", " A  B\tC ", "한글\u3000값", "\r\nA\vB", string([]byte{0xff, ' ', 'A'}),
	} {
		f.Add(source)
	}
	f.Fuzz(func(t *testing.T, source string) {
		if len(source) > 4096 {
			t.Skip()
		}
		cursor := NewWhitespaceFieldCursor(source)
		var got []string
		for {
			field, start, end, ok := cursor.Next()
			if !ok {
				break
			}
			if start < 0 || end < start || end > len(source) || source[start:end] != field {
				t.Fatalf("invalid field span %d:%d in %q", start, end, source)
			}
			got = append(got, field)
		}
		want := strings.FieldsFunc(source, IsSyntaxSpace)
		if !slices.Equal(got, want) || WhitespaceFieldCount(source) != len(want) ||
			CompactWhitespaceFields(source) != strings.Join(want, "") {
			t.Fatalf("fields(%q) = %#v, want %#v", source, got, want)
		}
	})
}
