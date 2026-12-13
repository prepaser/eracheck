package frontend

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestCompactExpressionParserKeepsOperatorsAtCallBoundaries(t *testing.T) {
	file, _ := preprocessFixture("@MAIN\nVALUE = 0^ABS(1)\nVALUE = ~ABS(1)\n", Request{})
	for line, want := range map[int]string{1: "ABS", 2: "ABS"} {
		record, ok := file.IR.Statement(file.Lines[line].Statement)
		if !ok {
			t.Fatalf("line %d statement is missing", line+1)
		}
		detail, _ := file.IR.StatementDetail(record.Detail)
		calls := file.IR.ExpressionCalls(detail.Calls)
		if len(calls) != 1 || file.IR.Symbol(calls[0].Target) != want {
			t.Fatalf("line %d calls = %#v", line+1, calls)
		}
	}
}

func TestCompactIndexUsesKeepCallAtomsAndQualifiedLocals(t *testing.T) {
	file, _ := preprocessFixture("@MAIN\n#DIM A, 2\nPRINTV A:PICK(0)\nPRINTV A:-PICK(0)\nPRINTV A:~PICK(0)\nPRINTV LOCAL@OTHER:1\n", Request{})
	wants := []struct {
		line, index int
		name        string
		argument    model.ExprKind
	}{
		{2, 0, "A", model.ExprCall},
		{3, 0, "A", model.ExprUnary},
		{4, 0, "A", model.ExprUnary},
		{5, 0, "LOCAL@OTHER", model.ExprInteger},
	}
	for _, want := range wants {
		record, ok := file.IR.Statement(file.Lines[want.line].Statement)
		if !ok {
			t.Fatalf("line %d statement is missing", want.line+1)
		}
		detail, _ := file.IR.StatementDetail(record.Detail)
		uses := file.IR.IndexUses(detail.Indexes)
		if len(uses) <= want.index {
			t.Fatalf("line %d index uses = %#v", want.line+1, uses)
		}
		node, ok := file.IR.Expr(uses[want.index].Expression)
		if !ok || file.IR.Symbol(node.Symbol()) != want.name {
			t.Fatalf("line %d array = %#v", want.line+1, node)
		}
		args := file.IR.ExprArgs(node)
		if len(args) != 1 {
			t.Fatalf("line %d args = %#v", want.line+1, args)
		}
		arg, ok := file.IR.Expr(args[0])
		if !ok || arg.Kind != want.argument {
			t.Fatalf("line %d index argument = %#v", want.line+1, arg)
		}
		if want.argument == model.ExprCall && file.IR.Symbol(arg.Symbol()) != "PICK" {
			t.Fatalf("line %d call argument = %#v", want.line+1, arg)
		}
	}
}

func TestCompactFormSyntaxIgnoresInterpolationDelimiters(t *testing.T) {
	for _, source := range []string{
		"@MAIN\nTRYGOTOFORM LABEL%TOSTR(1)%\n",
		"@MAIN\nTRYGOTOFORM LABEL%TOSTR(1)%TAIL\n",
		"@MAIN\nTRYGOTOFORM LABEL%STRLENS(\"%\")%\n",
	} {
		file, _ := preprocessFixture(source, Request{})
		record, _ := file.IR.Statement(file.Lines[1].Statement)
		detail, _ := file.IR.StatementDetail(record.Detail)
		target, ok := file.IR.FormTarget(detail.FormTarget)
		if !ok || target.HasArguments || target.Ambiguous || !target.Complete {
			t.Fatalf("source %q target = %#v", source, target)
		}
	}
}

func TestCompactFormattedExpressionsPublishNestedCallsAndIndexes(t *testing.T) {
	file, _ := preprocessFixture("@MAIN\nVALUE '= @\"%MISSING()%\"\nVALUE '= @\"%A:3%\"\n", Request{})
	for line := 1; line <= 2; line++ {
		record, _ := file.IR.Statement(file.Lines[line].Statement)
		detail, _ := file.IR.StatementDetail(record.Detail)
		if line == 1 {
			calls := file.IR.ExpressionCalls(detail.Calls)
			if len(calls) != 1 || file.IR.Symbol(calls[0].Target) != "MISSING" {
				t.Fatalf("nested calls = %#v", calls)
			}
			continue
		}
		uses := file.IR.IndexUses(detail.Indexes)
		if len(uses) != 1 {
			t.Fatalf("nested indexes = %#v", uses)
		}
		node, ok := file.IR.Expr(uses[0].Expression)
		if !ok || file.IR.Symbol(node.Symbol()) != "A" || !uses[0].Complete() {
			t.Fatalf("nested index = %#v, use = %#v", node, uses[0])
		}
	}
}

func TestCompactFormattedIndexesContinueAfterActiveNestedMarkers(t *testing.T) {
	source := "VALUE '= @\"%A:1 ;!; + B:2%\""
	file, _ := preprocessFixture("@MAIN\n"+source+"\n", Request{Engine: "emuera-em"})
	record, _ := file.IR.Statement(file.Lines[1].Statement)
	detail, _ := file.IR.StatementDetail(record.Detail)
	uses := file.IR.IndexUses(detail.Indexes)
	if len(uses) != 2 {
		t.Fatalf("nested indexes = %#v", uses)
	}
	for i, want := range []string{"A", "B"} {
		node, ok := file.IR.Expr(uses[i].Expression)
		if !ok || file.IR.Symbol(node.Symbol()) != want {
			t.Fatalf("index %d = %#v", i, node)
		}
	}
}

func TestCompactIndexesRespectActiveInlineMarkers(t *testing.T) {
	for _, test := range []struct {
		name  string
		debug bool
		mark  string
		want  []string
	}{
		{name: "bang", mark: ";!;", want: []string{"A", "B"}},
		{name: "debug", debug: true, mark: ";#;", want: []string{"A", "B"}},
		{name: "debug-disabled", mark: ";#;", want: []string{"A"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := "@MAIN\nPRINTV A:1 " + test.mark + " + B:2\n"
			file, _ := preprocessFixture(source, Request{Engine: "emuera-em", Debug: test.debug})
			record, ok := file.IR.Statement(file.Lines[1].Statement)
			if !ok {
				t.Fatal("statement is missing")
			}
			detail, _ := file.IR.StatementDetail(record.Detail)
			uses := file.IR.IndexUses(detail.Indexes)
			if len(uses) != len(test.want) {
				t.Fatalf("index uses = %#v, want %v", uses, test.want)
			}
			for i, want := range test.want {
				node, ok := file.IR.Expr(uses[i].Expression)
				if !ok || file.IR.Symbol(node.Symbol()) != want {
					t.Fatalf("index %d = %#v, want %q", i, node, want)
				}
			}
		})
	}
}
