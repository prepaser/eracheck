package frontend

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestModernMacroNamesUseOrdinalIgnoreCase(t *testing.T) {
	sources := []model.SourceFile{
		{ID: 1, Path: macrosERH, Text: "#DEFINE XS 1\n#DEFINE Xſ 0\n", Encoding: string(UTF8)},
		{ID: 2, Path: mainERB, Text: "@MAIN\nPRINTV XS\nPRINTV Xſ\n", Encoding: string(UTF8)},
	}
	project, candidates := preprocessProject(model.NewProject([]string{macrosERH, mainERB}, sources), Request{
		Engine:             "emuera-em",
		Runtime:            model.RuntimeSettings{Engine: "emuera-em", Loaded: true, IgnoreCase: model.TriEnabled},
		ExpressionPolicies: map[string]model.ExpressionPolicy{"PRINTV": {Mode: model.ExpressionEvaluationTopLevel}},
	}, nil)
	file := project.SourceView()[1]
	for _, candidate := range candidates {
		if candidate.Code == "ERA143" {
			t.Fatalf("distinct modern macro names were treated as a redefinition: %#v", candidates)
		}
	}
	want := []string{"1", "0"}
	got := make([]string, 0, len(want))
	for _, line := range file.Lines {
		if line.Statement == 0 {
			continue
		}
		statement := file.StatementAt(line.Statement)
		if statement.Command == "PRINTV" {
			got = append(got, statement.Operands)
		}
	}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("macro expansion = %#v, want %#v, lines=%#v, candidates=%#v", got, want, file.Lines, candidates)
	}
}

func TestModernExpressionCallNamesKeepOrdinalSpelling(t *testing.T) {
	file, _ := preprocessFixture("@MAIN\nIF Xſ() == 1\nENDIF\n", Request{
		Engine:  "emuera-em",
		Runtime: model.RuntimeSettings{Engine: "emuera-em", Loaded: true, IgnoreCase: model.TriEnabled},
	})
	record, _ := file.IR.Statement(file.Lines[1].Statement)
	detail, ok := file.IR.StatementDetail(record.Detail)
	if !ok {
		t.Fatalf("statement detail missing: %#v", record)
	}
	calls := file.IR.ExpressionCalls(detail.Calls)
	if len(calls) != 1 || file.IR.Symbol(calls[0].Target) != "Xſ" {
		t.Fatalf("expression call target = %#v, want Xſ", calls)
	}
}

func TestCommonMacroNamesStayUnknownWhenFoldsDiverge(t *testing.T) {
	sources := []model.SourceFile{
		{ID: 1, Path: macrosERH, Text: "#DEFINE XS 1\n#DEFINE Xſ 0\n", Encoding: string(UTF8)},
		{ID: 2, Path: mainERB, Text: "@MAIN\nPRINTV XS\nPRINTV Xſ\n[IF_Xſ]\nPRINTV 1 / 0\n[ENDIF]\n", Encoding: string(UTF8)},
	}
	project, candidates := preprocessProject(model.NewProject([]string{macrosERH, mainERB}, sources), Request{
		Engine:             "common",
		Runtime:            model.RuntimeSettings{Engine: "common", Loaded: true, IgnoreCase: model.TriEnabled},
		ExpressionPolicies: map[string]model.ExpressionPolicy{"PRINTV": {Mode: model.ExpressionEvaluationTopLevel}},
	}, nil)
	if len(candidates) != 0 {
		t.Fatalf("divergent common macro fold produced diagnostics: %#v", candidates)
	}
	file := project.SourceView()[1]
	if len(file.Lines) != 6 {
		t.Fatalf("macro source lines = %#v", file.Lines)
	}
	for _, index := range []int{1, 2} {
		line := file.Lines[index]
		statement := file.StatementAt(line.Statement)
		if !line.Ambiguous || statement.Command != "PRINTV" || statement.Operands == "0" || statement.Operands == "1" {
			t.Fatalf("divergent macro was treated as exact: %#v, statement=%#v", line, statement)
		}
	}
	if file.Lines[3].ConditionalDepth == 0 || file.Lines[4].ConditionalDepth == 0 {
		t.Fatalf("divergent macro conditional was resolved: %#v", file.Lines)
	}
}

func TestCommonExpressionCallKeepsAmbiguousName(t *testing.T) {
	file, _ := preprocessFixture("@MAIN\nIF Xſ() == 1\nENDIF\n", Request{
		Engine:  "common",
		Runtime: model.RuntimeSettings{Engine: "common", Loaded: true, IgnoreCase: model.TriEnabled},
	})
	record, _ := file.IR.Statement(file.Lines[1].Statement)
	detail, ok := file.IR.StatementDetail(record.Detail)
	if !ok {
		t.Fatalf("statement detail missing: %#v", record)
	}
	calls := file.IR.ExpressionCalls(detail.Calls)
	if len(calls) != 1 || file.IR.Symbol(calls[0].Target) != "Xſ" {
		t.Fatalf("common expression call target = %#v, want Xſ", calls)
	}
}

func TestCommonAmbiguousMacroMarksUndeclaredFoldedAlias(t *testing.T) {
	sources := []model.SourceFile{
		{ID: 1, Path: macrosERH, Text: "#DEFINE Xſ 0\n", Encoding: string(UTF8)},
		{ID: 2, Path: mainERB, Text: "@MAIN\n[IF_XS]\nPRINTV 1 / 0\n[ENDIF]\n", Encoding: string(UTF8)},
	}
	project, candidates := preprocessProject(model.NewProject([]string{macrosERH, mainERB}, sources), Request{
		Engine:             "common",
		Runtime:            model.RuntimeSettings{Engine: "common", Loaded: true, IgnoreCase: model.TriEnabled},
		ExpressionPolicies: map[string]model.ExpressionPolicy{"PRINTV": {Mode: model.ExpressionEvaluationTopLevel}},
	}, nil)
	if len(candidates) != 0 {
		t.Fatalf("common macro alias diagnostics = %#v", candidates)
	}
	file := project.SourceView()[1]
	if len(file.Lines) != 4 || file.Lines[1].ConditionalDepth == 0 || file.Lines[2].ConditionalDepth == 0 || file.StatementAt(file.Lines[1].Statement).Text != "[IF_XS]" {
		t.Fatalf("common folded alias was resolved instead of left unknown: %#v", file.Lines)
	}
}

func TestRawPrintSingleQuotesDoNotExpandMacros(t *testing.T) {
	macros := map[string]string{"FOO": "1 / 0", "VALUE": "2 / 0"}
	for _, command := range []string{"PRINTV", "PRINTVL", "PRINTVW", "PRINTS", "PRINTSL", "PRINTSW", "PRINTFORMS", "PRINTFORMSL", "PRINTFORMSW"} {
		t.Run(command, func(t *testing.T) {
			line := command + " 'FOO, VALUE"
			context := macroContext(line, command)
			context.PolicyKnown = true
			switch command {
			case "PRINTV":
				context.Policy = model.ExpressionPolicy{Mode: model.ExpressionEvaluationTopLevel}
			default:
				context.Policy = model.ExpressionPolicy{Mode: model.ExpressionEvaluationWhole}
			}
			got, cyclic, changed := ExpandStatementMacros(line, macros, context)
			want := command + " 'FOO, 2 / 0"
			if got != want || cyclic || !changed {
				t.Fatalf("expansion = %q, %v, %v; want %q", got, cyclic, changed, want)
			}
		})
	}
}
