package frontend

import (
	"fmt"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func macroContext(statement string, command string) MacroExpansionContext {
	parsed := model.ParseStatement(statement)
	if command != "" {
		parsed.Command = command
	}
	return MacroExpansionContext{
		Statement:    parsed,
		SyntaxPolicy: model.DefaultSyntaxPolicy(),
	}
}

func TestExpandMacrosUsesRuntimeExpansionBudget(t *testing.T) {
	macros := map[string]string{}
	for i := range 18 {
		macros[fmt.Sprintf("M%d", i)] = fmt.Sprintf("M%d", i+1)
	}
	got, cyclic, changed := ExpandMacros("CALL M0", macros)
	if got != "CALL M18" || cyclic || !changed {
		t.Fatalf("18-step chain = %q, %v, %v", got, cyclic, changed)
	}
	for i := range 101 {
		macros[fmt.Sprintf("N%d", i)] = fmt.Sprintf("N%d", i+1)
	}
	got, cyclic, _ = ExpandMacros("CALL N0", macros)
	if !cyclic || got == "CALL N101" {
		t.Fatalf("over-limit chain = %q, %v", got, cyclic)
	}
}

func TestMacroExpansionBudgetAllowsUnchangedSpans(t *testing.T) {
	line := "VALUE, " + strings.TrimSuffix(strings.Repeat("MAC+", 100), "+")
	spans := []expressionSpan{{start: 0, end: 5}, {start: 7, end: len(line)}}
	got, cyclic, changed := expandMacroSpansWithOptions(line, spans, map[string]string{"MAC": "1"}, model.DefaultSyntaxPolicy(), false, false, false, nil)
	if cyclic || !changed || got != "VALUE, "+strings.TrimSuffix(strings.Repeat("1+", 100), "+") {
		t.Fatalf("100 expansions across spans = %q, %t, %t", got, cyclic, changed)
	}
}

func TestExpandMacrosDetectsDirectSelfReference(t *testing.T) {
	got, cyclic, changed := ExpandMacros("CALL A", map[string]string{"A": "A"})
	if got != "CALL A" || !cyclic || changed {
		t.Fatalf("self-reference = %q, %v, %v", got, cyclic, changed)
	}
}

func TestExpandStatementMacrosContext(t *testing.T) {
	macros := map[string]string{"TARGET": "VALUE", "ARG": "1", "COLOR": "red", "INDEX": "0", "DEFAULT": "1", "SIZE": "1"}
	tests := []struct {
		name, line, command, want string
		kind                      model.StatementKind
	}{
		{"print prefix variable", `PRINT_TEXT:INDEX = hello`, "PRINT_TEXT", `PRINT_TEXT:0 = hello`, model.StatementCommand},
		{"raw print", `PRINTL TARGET`, "PRINTL", `PRINTL TARGET`, model.StatementCommand},
		{"raw color", `SETCOLORBYNAME COLOR`, "SETCOLORBYNAME", `SETCOLORBYNAME COLOR`, model.StatementCommand},
		{"directive", `[IF_TARGET]`, "IF_TARGET", `[IF_TARGET]`, model.StatementDirective},
		{"dimension", `#DIM ARRAY, SIZE`, "#DIM", `#DIM ARRAY, 1`, model.StatementDirective},
		{"function header", `@F(ARG:INDEX = DEFAULT)`, "", `@F(ARG:0 = 1)`, model.StatementFunction},
		{"expression", `IF TARGET == ARG`, "IF", `IF VALUE == 1`, model.StatementCommand},
		{"formatted", `PRINTFORM TARGET {TARGET} %ARG%`, "PRINTFORM", `PRINTFORM TARGET {VALUE} %1%`, model.StatementCommand},
		{"assignment", `TARGET = ARG`, "", `VALUE = 1`, model.StatementCommand},
		{"formatted assignment", `TARGET = @"TARGET {ARG}"`, "", `VALUE = @"TARGET {1}"`, model.StatementCommand},
		{"formatted call", `CALL FN, @"TARGET %FN("TARGET", ARG)%", ARG`, "CALL", `CALL FN, @"TARGET %FN("TARGET", 1)%", 1`, model.StatementCommand},
		{"conditional formatted assignment", `TARGET '= \@ ARG ? TARGET # {ARG} \@`, "", `VALUE '= \@ 1 ? TARGET # {1} \@`, model.StatementCommand},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			context := macroContext(test.line, test.command)
			context.Statement.Kind = test.kind
			got, cyclic, changed := ExpandStatementMacros(test.line, macros, context)
			if got != test.want || cyclic || changed != (got != test.line) {
				t.Fatalf("expansion = %q, %v, %v", got, cyclic, changed)
			}
		})
	}
}

func TestExpandStatementMacrosDeclarationNames(t *testing.T) {
	macros := map[string]string{
		"DIM":     "BROKEN",
		"FOO":     "BAR",
		"ARG":     "VALUE",
		"INDEX":   "0",
		"DEFAULT": "1",
		"SIZE":    "2",
	}
	tests := []struct {
		name, line, want string
		kind             model.StatementKind
	}{
		{"function name and formal", `@FOO(ARG:INDEX = DEFAULT)`, `@BAR(VALUE:0 = 1)`, model.StatementFunction},
		{"label name", `$FOO`, `$BAR`, model.StatementLabel},
		{"numeric declaration name", `#DIM FOO, SIZE`, `#DIM BAR, 2`, model.StatementDirective},
		{"string declaration name", `#DIMS FOO, SIZE`, `#DIMS BAR, 2`, model.StatementDirective},
		{"declaration command", `#DIM FOO = SIZE`, `#DIM BAR = 2`, model.StatementDirective},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			context := macroContext(test.line, "")
			context.Statement.Kind = test.kind
			context.ExpandDeclarationNames = true
			got, cyclic, changed := ExpandStatementMacros(test.line, macros, context)
			if got != test.want || cyclic || !changed {
				t.Fatalf("expansion = %q, %v, %v; want %q", got, cyclic, changed, test.want)
			}
		})
	}
}

func TestERBDeclarationNamesExpandAfterERHLoading(t *testing.T) {
	sources := []model.SourceFile{
		{ID: 1, Path: macrosERH, Text: "#DEFINE FOO BAR\n#DEFINE ARG VALUE\n#DEFINE SIZE 2\n#DIM FOO, SIZE\n", Encoding: string(UTF8)},
		{ID: 2, Path: mainERB, Text: "@FOO(ARG:INDEX = DEFAULT)\n#DIM FOO, SIZE\n$FOO\nRETURN\n", Encoding: string(UTF8)},
	}
	project, candidates := preprocessProject(model.NewProject([]string{macrosERH, mainERB}, sources), Request{}, nil)
	if len(candidates) != 0 {
		t.Fatalf("candidates = %#v", candidates)
	}
	header := project.SourceView()[0]
	if len(header.Lines) != 1 || header.StatementAt(header.Lines[0].Statement).Text != "#DIM FOO, SIZE" {
		t.Fatalf("ERH declaration = %#v", header.Lines)
	}
	file := project.SourceView()[1]
	function := file.StatementAt(file.Lines[0].Statement)
	if function.Name != "BAR" || function.Text != "@BAR(VALUE:INDEX = DEFAULT)" {
		t.Fatalf("function = %#v", function)
	}
	dimension := file.StatementAt(file.Lines[1].Statement)
	if dimension.Text != "#DIM BAR, 2" {
		t.Fatalf("dimension = %#v", dimension)
	}
	label := file.StatementAt(file.Lines[2].Statement)
	if label.Name != "BAR" || label.Text != "$BAR" {
		t.Fatalf("label = %#v", label)
	}
}

func TestExpandStatementMacrosForExpressionPrintCommands(t *testing.T) {
	macros := map[string]string{"EXPR": "1 / 0"}
	for _, test := range []struct {
		command, mode string
		want          string
		policy        model.ExpressionEvaluation
	}{
		{command: "PRINTV", want: "PRINTV 1 / 0", policy: model.ExpressionEvaluationTopLevel},
		{command: "PRINTS", want: "PRINTS 1 / 0", policy: model.ExpressionEvaluationWhole},
		{command: "PRINTFORMS", want: "PRINTFORMS 1 / 0", policy: model.ExpressionEvaluationWhole},
		{command: "PRINTL", want: "PRINTL EXPR", policy: model.ExpressionEvaluationNone},
	} {
		t.Run(test.command, func(t *testing.T) {
			line := test.command + " EXPR"
			context := macroContext(line, test.command)
			context.Policy = model.ExpressionPolicy{Mode: test.policy}
			context.PolicyKnown = true
			got, cyclic, changed := ExpandStatementMacros(line, macros, context)
			if got != test.want || cyclic || (got != line) != changed {
				t.Fatalf("expansion = %q, %v, %v", got, cyclic, changed)
			}
		})
	}
}

func TestExpandStatementMacrosPreservesRawStringCommands(t *testing.T) {
	macros := map[string]string{"COLOR": "Red"}
	for _, command := range []string{"ALIGNMENT", "BEGIN", "CALLEVENT", "FORCE_BEGIN", "SETBGCOLORBYNAME", "SETCOLORBYNAME"} {
		line := command + " COLOR"
		context := macroContext(line, command)
		got, cyclic, changed := ExpandStatementMacros(line, macros, context)
		if got != line || cyclic || changed {
			t.Fatalf("%s expansion = %q, %v, %v", command, got, cyclic, changed)
		}
	}
}

func TestExpandStatementMacrosDoesNotTouchCommentsOrQuotedText(t *testing.T) {
	line := `IF TARGET == "TARGET" ; TARGET`
	ctx := macroContext(line, "IF")
	got, cyclic, _ := ExpandStatementMacros(line, map[string]string{"TARGET": "VALUE"}, ctx)
	if got != `IF VALUE == "TARGET" ; TARGET` || cyclic {
		t.Fatalf("comment/quoted expansion = %q, %v", got, cyclic)
	}
}

func TestMacroTokenBoundaries(t *testing.T) {
	macros := map[string]string{"MINUS": "-", "EMPTY": "", "VALUE": "2 ; ignored", "MOD": "5%2"}
	for _, test := range []struct{ source, want string }{
		{"A=1-MINUS 1", "A=1- - 1"},
		{"A=1VALUE", "A=1 2 "},
		{"A=1+EMPTY+1", "A=1+ +1"},
		{"A=VALUE+1 ; retained", "A=2 +1 ; retained"},
		{"PRINTFORM %MOD%", "PRINTFORM %(5%2)%"},
	} {
		got, cyclic, changed := ExpandStatementMacros(test.source, macros, macroContext(test.source, ""))
		if got != test.want || cyclic || !changed {
			t.Errorf("%q = %q, cyclic %t, changed %t; want %q", test.source, got, cyclic, changed, test.want)
		}
	}
}

func TestMacroFormattedArgumentInRawExpression(t *testing.T) {
	line := `PRINTV @"{M}",M`
	context := macroContext(line, "")
	context.PolicyKnown = true
	context.Policy.Mode = model.ExpressionEvaluationTopLevel
	got, cyclic, changed := ExpandStatementMacros(line, map[string]string{"M": "1"}, context)
	if got != `PRINTV @"{1}",1` || cyclic || !changed {
		t.Fatalf("formatted argument = %q, %t, %t", got, cyclic, changed)
	}
}

func TestMacroFormattedFragmentsHaveSeparateBudgets(t *testing.T) {
	terms := strings.TrimSuffix(strings.Repeat("M+", 100), "+")
	line := "PRINTFORM {" + terms + "} {" + terms + "}"
	got, cyclic, changed := ExpandStatementMacros(line, map[string]string{"M": "1"}, macroContext(line, ""))
	if cyclic || !changed || strings.Contains(got, "M+") || strings.Contains(got, "M}") {
		t.Fatalf("independent fragments: cyclic %t, changed %t", cyclic, changed)
	}
	line = `PRINTFORM \@ ` + terms + ` + STRLEN(@"{` + terms + `}") ? yes # no \@`
	got, cyclic, changed = ExpandStatementMacros(line, map[string]string{"M": "1"}, macroContext(line, ""))
	if cyclic || !changed || strings.Contains(got, "M+") || strings.Contains(got, "M}") {
		t.Fatalf("nested fragments: cyclic %t, changed %t, text %q", cyclic, changed, got)
	}
	line = "PRINTFORM {" + terms + "+M}"
	if _, cyclic, _ := ExpandStatementMacros(line, map[string]string{"M": "1"}, macroContext(line, "")); !cyclic {
		t.Fatal("101 expansions in one fragment were accepted")
	}
}
