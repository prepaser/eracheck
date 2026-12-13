package frontend

import (
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestConditionalBranchHistoryAndInactiveContinuation(t *testing.T) {
	for _, source := range []string{
		"@MAIN\n[IF FIRST]\nPRINTL selected\n[ELSEIF SECOND]\nPRINTL ignored\n[ELSE]\nCALL MISSING\n[ENDIF]\nRETURN\n",
		"[IF OFF]\n{\nPRINTL ignored\n[ENDIF]\n@MAIN\nRETURN\n",
	} {
		file, candidates := preprocessFixture(source, Request{Defines: map[string]bool{"FIRST": true}})
		if len(candidates) != 0 || len(file.Functions) != 1 {
			t.Fatalf("functions=%v candidates=%v", file.Functions, candidates)
		}
		for _, line := range file.Lines {
			if file.StatementAt(line.Statement).Target == "MISSING" && line.Analyze {
				t.Fatal("selected IF reactivated ELSE")
			}
		}
	}
}

func TestConditionalSourceMacroIsNotExpandedInDefinitionQuery(t *testing.T) {
	sources := []model.SourceFile{
		{ID: 1, Path: macrosERH, Text: "#DEFINE FEATURE_ON 1\n", Encoding: string(UTF8)},
		{ID: 2, Path: mainERB, Text: "@MAIN\n[IF FEATURE_ON]\nPRINTL selected\n[ELSE]\nCALL MISSING\n[ENDIF]\nRETURN\n", Encoding: string(UTF8)},
	}
	project, candidates := preprocessProject(model.NewProject([]string{macrosERH, mainERB}, sources), Request{}, nil)
	if len(candidates) != 0 {
		t.Fatal(candidates)
	}
	file := project.SourceView()[1]
	for _, line := range file.Lines {
		if file.StatementAt(line.Statement).Target == "MISSING" && line.Analyze {
			t.Fatal("known source macro selected fallback")
		}
		if line.Analyze && line.ConditionalDepth != 0 {
			t.Fatal("known condition published uncertain source")
		}
	}
}

func TestUnknownMacroBranchesDoNotPublishOneBranchValue(t *testing.T) {
	environment := joinMacroBranches([]macroEnvironment{
		{values: map[string]string{"CHOICE": "1", "SAME": "3"}},
		{values: map[string]string{"CHOICE": "2", "SAME": "3"}},
	})
	if _, found := environment.values["CHOICE"]; found || !environment.unknown["CHOICE"] {
		t.Fatal("different branch bindings became one constant")
	}
	if environment.values["SAME"] != "3" || environment.unknown["SAME"] {
		t.Fatal("identical branch bindings lost certainty")
	}
}

func TestExplicitDefinesKeepCLINameNormalization(t *testing.T) {
	file, candidates := preprocessFixture("@MAIN\n[IF feature]\nRETURN\n[ELSE]\nCALL MISSING\n[ENDIF]\n", Request{
		Defines: map[string]bool{"FEATURE": true},
		Runtime: model.RuntimeSettings{Loaded: true, IgnoreCase: model.TriDisabled},
	})
	if len(candidates) != 0 {
		t.Fatal(candidates)
	}
	for _, line := range file.Lines {
		if line.Analyze && file.StatementAt(line.Statement).Target == "MISSING" {
			t.Fatal("exact runtime namespace lost the explicit CLI define")
		}
	}
}

func TestActiveContinuationMarkersRejectTrailingText(t *testing.T) {
	for _, marker := range []string{"{ trailing", "} trailing"} {
		_, candidates := preprocessFixture("@MAIN\n"+marker+"\nRETURN\n", Request{})
		found := false
		for _, candidate := range candidates {
			found = found || candidate.Code == "ERA159"
		}
		if !found {
			t.Fatalf("marker %q candidates=%+v", marker, candidates)
		}
	}
}

func TestInactiveNativeDebugDoesNotExposeOrdinaryTerminators(t *testing.T) {
	file, candidates := preprocessFixture("@MAIN\nIF ARG\n[IF_DEBUG]\nIF ARG:1\nRETURN\nELSE\nRETURN\nENDIF\n[ENDIF]\nENDIF\nRETURN\n", Request{})
	if len(candidates) != 0 {
		t.Fatal(candidates)
	}
	for _, line := range file.Lines {
		if line.Line >= 3 && line.Line <= 9 && line.Analyze {
			t.Fatalf("inactive debug source became executable: %+v", line)
		}
	}
}

func TestNativeDebugDirectivesNormalizeBySyntaxPolicy(t *testing.T) {
	for _, test := range []struct {
		directive string
		debug     bool
		analyze   bool
	}{
		{"IF_DEBUG", false, false},
		{"IF_DEBUG", true, true},
		{"IF_NDEBUG", false, true},
		{"IF_NDEBUG", true, false},
	} {
		file, candidates := preprocessFixture("@MAIN\n["+test.directive+"]\n@BAD(1)\n[ENDIF]\n", Request{Debug: test.debug})
		if len(candidates) != 0 || file.Lines[2].Analyze != test.analyze || file.Lines[2].Ambiguous {
			t.Fatalf("directive %q debug=%v: lines=%#v candidates=%#v", test.directive, test.debug, file.Lines, candidates)
		}
	}
	file, candidates := preprocessFixture("@MAIN\n[IF DEBUG]\n@BAD(1)\n[ENDIF]\n", Request{Defines: map[string]bool{"DEBUG": true}})
	if len(candidates) != 0 || !file.Lines[2].Analyze {
		t.Fatalf("macro IF DEBUG lost its distinction: lines=%#v candidates=%#v", file.Lines, candidates)
	}
}

func TestNestedDebugConditionRestoresInactiveParent(t *testing.T) {
	for _, debug := range []bool{false, true} {
		outer, inner := "IF_DEBUG", "IF_NDEBUG"
		if debug {
			outer, inner = inner, outer
		}
		source := "@MAIN\n[" + outer + "]\nPRINTL before\n[" + inner + "]\nPRINTL inside\n[ENDIF]\nPRINTL after\n[ENDIF]\nPRINTL visible\nRETURN\n"
		file, candidates := preprocessFixture(source, Request{Debug: debug})
		if len(candidates) != 0 {
			t.Fatalf("debug=%v candidates=%#v", debug, candidates)
		}
		for _, line := range file.Lines {
			switch line.Line {
			case 3, 7:
				if line.Analyze {
					t.Fatalf("debug=%v inactive parent line=%+v", debug, line)
				}
			case 5, 9:
				if !line.Analyze || line.ConditionalDepth != 0 || line.Ambiguous {
					t.Fatalf("debug=%v active line=%+v", debug, line)
				}
			}
		}
	}
}

func TestNestedUnknownOverrideKeepsLinesAndNextFunction(t *testing.T) {
	source := "@MAIN\n[IF FLAG]\n[IF_NDEBUG]\nRETURN\n[ENDIF]\n[ENDIF]\nPRINTV 1/0\n@OTHER\nPRINTV 1/0\nRETURN\n"
	file, _ := preprocessFixture(source, Request{})
	for _, line := range file.Lines {
		switch line.Line {
		case 7:
			if !line.Analyze || line.Ambiguous {
				t.Fatalf("conditional tail = %+v", line)
			}
		case 8, 9:
			if !line.Analyze || line.Ambiguous {
				t.Fatalf("next function = %+v", line)
			}
		}
	}
}

func TestNestedUnknownOverrideKeepsLaterSyntaxDiagnostics(t *testing.T) {
	source := "@MAIN\n[IF FLAG]\n[IF_NDEBUG]\nRETURN\n[ENDIF]\n[ENDIF]\n:bad\nRETURN\n"
	_, candidates := preprocessFixture(source, Request{})
	for _, candidate := range candidates {
		if candidate.Code == "ERA054" && candidate.At.Line == 7 {
			return
		}
	}
	t.Fatalf("later syntax error missing: %+v", candidates)
}

func TestSkipBlockStillSuppressesNestedActiveCondition(t *testing.T) {
	source := "@MAIN\n[SKIPSTART]\n[IF_NDEBUG]\nPRINTL skipped\n[ENDIF]\n[SKIPEND]\nPRINTL visible\nRETURN\n"
	file, _ := preprocessFixture(source, Request{})
	for _, line := range file.Lines {
		if line.Line == 4 && line.Analyze || line.Line == 7 && !line.Analyze {
			t.Fatalf("unexpected skip activity: %+v", line)
		}
	}
}

func TestNativeDebugKeywordsRemainCaseSensitive(t *testing.T) {
	file, candidates := preprocessFixture("@MAIN\n[if_debug]\n@BAD(1)\n[ENDIF]\n", Request{})
	if len(file.Functions) != 2 {
		t.Fatalf("lowercase native directive removed a function: functions=%#v", file.Functions)
	}
	if len(candidates) != 2 || candidates[0].Code != "ERA041" || candidates[1].Code != "ERA145" {
		t.Fatalf("lowercase native directive candidates=%#v", candidates)
	}
}

func TestAnalyzeUnclosedContinuationEndsAtEOF(t *testing.T) {
	file, candidates := preprocessFixture("@MAIN\n{\nPRINTL x", Request{})
	if len(candidates) != 1 || file.Lines[1].EndLine != 3 {
		t.Fatalf("lines=%#v candidates=%#v", file.Lines, candidates)
	}
}

func TestFullWidthSpaceChecksOnlyEvaluatedFormattedFragments(t *testing.T) {
	for _, test := range []struct {
		source string
		want   bool
	}{
		{`CALL H, @"raw　%F("one　/two")%　raw"`, false},
		{`CALL H, @"raw　%F(　1)%"`, true},
		{`IF F(　1)`, true},
		{`TXT '= \@ FLAG ? raw　text # %TXT% \@`, false},
		{`TXT '= \@ F(　1) ? raw text # %TXT% \@`, true},
	} {
		if got := containsUnallowedFullWidthSpace(test.source); got != test.want {
			t.Fatalf("source=%q full-width expression=%v, want %v", test.source, got, test.want)
		}
	}
}

func TestFullWidthSpaceCheckFailsClosedPastFormattedDepthLimit(t *testing.T) {
	source := strings.Repeat(`\@1?`, 65) + "VALUE　" + strings.Repeat(`#safe\@`, 65)
	if !containsUnallowedFullWidthSpace(source) {
		t.Fatal("deep formatted expression was accepted despite an unallowed full-width space")
	}
}

func TestConditionalMacroSnapshotsOnMutation(t *testing.T) {
	tests := []struct {
		name    string
		lines   []string
		value   string
		unknown bool
	}{
		{"unchanged", []string{"[IF FIRST]", "[ELSE]", "[ENDIF]"}, "old", false},
		{"first branch", []string{"[IF FIRST]", "#DEFINE VALUE new", "[ELSE]", "[ENDIF]"}, "", true},
		{"second branch", []string{"[IF FIRST]", "[ELSE]", "#DEFINE VALUE new", "[ENDIF]"}, "", true},
		{"same branches", []string{"[IF FIRST]", "#DEFINE VALUE new", "[ELSE]", "#DEFINE VALUE new", "[ENDIF]"}, "new", false},
		{"nested branch", []string{"[IF FIRST]", "[IF SECOND]", "#DEFINE VALUE new", "[ELSE]", "#DEFINE VALUE new", "[ENDIF]", "[ELSE]", "#DEFINE VALUE new", "[ENDIF]"}, "new", false},
		{"nested unknown", []string{"[IF FIRST]", "[IF SECOND]", "#DEFINE VALUE new", "[ENDIF]", "[ELSE]", "#DEFINE VALUE new", "[ENDIF]"}, "", true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			p := sourcePreprocessor{macros: map[string]string{"VALUE": "old"}, unknownMacros: map[string]bool{}}
			for _, line := range test.lines {
				if strings.HasPrefix(line, "#DEFINE") {
					p.define(line, model.Location{})
					continue
				}
				statement := NormalizeConditionalDirective(model.ParseStatement(line))
				got := p.updateConditional(line, statement.Command, model.Location{})
				if got == model.CFGNone {
					t.Fatalf("conditional %q has no CFG boundary", line)
				}
			}
			value, exists := p.macros["VALUE"]
			if value != test.value || exists != (test.value != "") || p.unknownMacros["VALUE"] != test.unknown {
				t.Fatalf("value=%q exists=%v unknown=%v", value, exists, p.unknownMacros["VALUE"])
			}
		})
	}
}

func TestUnchangedConditionalNormalizesUnknownMacros(t *testing.T) {
	p := sourcePreprocessor{macros: map[string]string{"VALUE": "old"}, unknownMacros: map[string]bool{"VALUE": true}}
	for _, line := range []string{"[IF FIRST]", "[IF SECOND]", "[ENDIF]", "[ELSE]", "#DEFINE VALUE new", "[ENDIF]"} {
		if strings.HasPrefix(line, "#DEFINE") {
			p.define(line, model.Location{})
			continue
		}
		statement := NormalizeConditionalDirective(model.ParseStatement(line))
		p.updateConditional(line, statement.Command, model.Location{})
	}
	if _, exists := p.macros["VALUE"]; exists || !p.unknownMacros["VALUE"] {
		t.Fatalf("values=%v unknown=%v", p.macros, p.unknownMacros)
	}
}

func TestSkipMismatchedDirectiveConsumesNativeMatch(t *testing.T) {
	for _, test := range []struct {
		name, source string
		skipped      bool
	}{
		{"endif", "[SKIPSTART]\n[ENDIF]\n[SKIPEND]\nPRINTV 1/0\n", true},
		{"crossed", "[SKIPSTART]\n[IF FEATURE]\n[SKIPEND]\n[ENDIF]\n[SKIPEND]\nPRINTV 1/0\n", true},
		{"consumed conditional", "[SKIPSTART]\n[IF_DEBUG]\n[SKIPEND]\n[SKIPEND]\nPRINTV 1/0\n", true},
		{"balanced", "[SKIPSTART]\n[IF FEATURE]\n[ENDIF]\n[SKIPEND]\nPRINTV 1/0\n", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			file, _ := preprocessFixture("@MAIN\n"+test.source+"RETURN\n", Request{Engine: "emuera-em"})
			found := false
			for _, line := range file.Lines {
				if file.StatementAt(line.Statement).Text == "PRINTV 1/0" {
					found = true
					if line.Analyze == test.skipped {
						t.Fatalf("Analyze=%v, skipped=%v", line.Analyze, test.skipped)
					}
				}
			}
			if !found {
				t.Fatal("missing print statement")
			}
		})
	}
}
