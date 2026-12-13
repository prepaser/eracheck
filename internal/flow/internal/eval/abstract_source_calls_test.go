package eval

import "testing"

func TestFormattedCursorRejectsInvalidBoundsAndExhaustedBudget(t *testing.T) {
	for _, start := range []int{-1, 0, 20} {
		if formattedRegionEnd("plain", start) != -1 || formattedConditionalStartDepth("plain", start, 0) {
			t.Fatal("invalid FORM delimiter accepted")
		}
	}
	source := `\@1?left#right\@`
	if formattedRegionEndDepth(source, 0, 32) != -1 || formattedConditionalStartDepth(source, 0, 32) || topLevelDelimiterDepth("left#right", '#', 32) != -1 {
		t.Fatal("FORM recursion budget ignored")
	}
	if got := formattedExpressionEffectSourcesDepth("OPAQUE()", 32); len(got) != 1 || got[0] != "OPAQUE()" {
		t.Fatal("budget exhaustion discarded possible effects")
	}
	for _, source := range []string{`{BEFORE()} {BROKEN`, `{BEFORE()} %BROKEN`} {
		if got := FormattedExpressionEffectSources(source); len(got) != 1 || got[0] != "BEFORE()" {
			t.Fatalf("malformed suffix discarded preceding effects: %q: %v", source, got)
		}
	}
}

func TestFormattedExpressionEffectSourcesSelectsConstantBranch(t *testing.T) {
	tests := []struct {
		name   string
		source string
		want   []string
	}{
		{name: "true", source: `PRINTFORM \@1?{SAFE()}#{SETVAR("VALUE", 2)}\@`, want: []string{"1", "SAFE()"}},
		{name: "false", source: `PRINTFORM \@0?{SETVAR("VALUE", 2)}#{SAFE()}\@`, want: []string{"0", "SAFE()"}},
		{name: "unknown", source: `PRINTFORM \@FLAG?{LEFT()}#{RIGHT()}\@`, want: []string{"FLAG", "LEFT()", "RIGHT()"}},
		{name: "condition effect", source: `PRINTFORM \@GETVAR("FLAG")?{LEFT()}#{RIGHT()}\@`, want: []string{`GETVAR("FLAG")`, "LEFT()", "RIGHT()"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := FormattedExpressionEffectSources(test.source)
			if len(got) != len(test.want) {
				t.Fatalf("sources = %#v, want %#v", got, test.want)
			}
			for i := range got {
				if got[i] != test.want[i] {
					t.Fatalf("sources = %#v, want %#v", got, test.want)
				}
			}
		})
	}
}

func TestFormattedExpressionEffectSourcesKeepsNestedUnknownBranches(t *testing.T) {
	source := `PRINTFORM \@1?\@FLAG?{LEFT()}#{RIGHT()}\@#{SETVAR("VALUE", 2)}\@`
	got := FormattedExpressionEffectSources(source)
	want := []string{"1", "FLAG", "LEFT()", "RIGHT()"}
	if len(got) != len(want) {
		t.Fatalf("sources = %#v, want %#v", got, want)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("sources = %#v, want %#v", got, want)
		}
	}
}

func TestFormattedExpressionEffectSourcesKeepsAdjacentEffects(t *testing.T) {
	source := `PRINTFORM {BEFORE()} \@1?{SAFE()}#{SETVAR("VALUE", 2)}\@ {AFTER()}`
	got := FormattedExpressionEffectSources(source)
	want := []string{"BEFORE()", "1", "SAFE()", "AFTER()"}
	if len(got) != len(want) {
		t.Fatalf("sources = %#v, want %#v", got, want)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("sources = %#v, want %#v", got, want)
		}
	}
}

func TestFormattedExpressionEffectSourcesKeepsMalformedEffectsConservative(t *testing.T) {
	source := `PRINTFORM \@1?{LEFT()}#{RIGHT()}`
	got := FormattedExpressionEffectSources(source)
	want := []string{"LEFT()", "RIGHT()"}
	if len(got) != len(want) {
		t.Fatalf("sources = %#v, want %#v", got, want)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("sources = %#v, want %#v", got, want)
		}
	}
}

func TestFormattedExpressionEffectSourcesAcceptsPlainFormText(t *testing.T) {
	if got := FormattedExpressionEffectSources(`PRINTFORM \@plain text\@`); len(got) != 0 {
		t.Fatalf("plain FORM text produced effects: %#v", got)
	}
}

func TestSelectFormattedBody(t *testing.T) {
	for _, tc := range []struct {
		source, want string
	}{
		{`before\@1?{1,-1}#other\@after`, `before{1,-1}after`},
		{`\@1?\@0?bad#{1,2}\@#other\@`, `{1,2}`},
		{`{STRLEN("\@"),2}`, `{STRLEN("\@"),2}`},
	} {
		got, ok := SelectFormattedBody(tc.source, func(source string) (bool, bool) {
			value, known := evalConstCondition(source, nil)
			return value != 0, known
		}, nil)
		if !ok || got != tc.want {
			t.Errorf("%q: got %q, %v; want %q", tc.source, got, ok, tc.want)
		}
	}
}

func TestSelectFormattedBodyReportsFieldKind(t *testing.T) {
	var numeric []bool
	got, ok := SelectFormattedBody(`%S,-1%\@1?{N,-1}#%T%\@`, func(string) (bool, bool) {
		return true, true
	}, func(_ string, isNumeric bool) {
		numeric = append(numeric, isNumeric)
	})
	if !ok || got != `%S,-1%{N,-1}` || len(numeric) != 2 || numeric[0] || !numeric[1] {
		t.Fatalf("source = %q, ok = %v, numeric = %v", got, ok, numeric)
	}
}
