package frontend

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestCallArgumentsKeepNonSyntaxWhitespaceActuals(t *testing.T) {
	file, candidates := preprocessFixture("@MAIN\nCALL TARGET(\u00a0)\n", Request{})
	if len(candidates) != 0 {
		t.Fatalf("candidates = %#v", candidates)
	}
	record, ok := file.IR.Statement(file.Lines[1].Statement)
	if !ok {
		t.Fatal("call statement is missing")
	}
	detail, _ := file.IR.StatementDetail(record.Detail)
	arguments := file.IR.Operands(detail.CallArguments)
	if len(arguments) != 1 || file.IR.Text(arguments[0].Text) != "\u00a0" {
		t.Fatalf("arguments = %#v", arguments)
	}

	call, ok := parseExpressionCall("F(\u00a0)", 0, "F", 1, model.DefaultSyntaxPolicy(), false)
	if !ok || len(call.arguments) != 1 {
		t.Fatalf("expression call = %#v, ok = %v", call, ok)
	}

	file, candidates = preprocessFixture("@MAIN\nCALLFORM TARGET,\u00a0\n", Request{})
	if len(candidates) != 0 {
		t.Fatalf("form candidates = %#v", candidates)
	}
	record, ok = file.IR.Statement(file.Lines[1].Statement)
	if !ok {
		t.Fatal("form statement is missing")
	}
	detail, _ = file.IR.StatementDetail(record.Detail)
	target, ok := file.IR.FormTarget(detail.FormTarget)
	if !ok {
		t.Fatal("form target is missing")
	}
	arguments = file.IR.Operands(target.Arguments)
	if len(arguments) != 1 || file.IR.Text(arguments[0].Text) != "\u00a0" {
		t.Fatalf("form arguments = %#v", arguments)
	}
}
