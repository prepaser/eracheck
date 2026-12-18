package frontend

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestCompactShiftAssignment(t *testing.T) {
	for _, test := range []struct {
		source, target, op, value string
	}{
		{"LOCAL <<= 2", "LOCAL", "<<=", "2"},
		{"LOCAL:1 >>= 3", "LOCAL:1", ">>=", "3"},
		{"LOCAL:(ARG == 2) >>= 3", "LOCAL:(ARG == 2)", ">>=", "3"},
	} {
		file, candidates := preprocessFixture("@MAIN\n"+test.source+"\n", Request{})
		if len(candidates) != 0 {
			t.Fatalf("%q: candidates=%#v", test.source, candidates)
		}
		record, ok := file.IR.Statement(file.Lines[1].Statement)
		if !ok || record.Flags&model.StatementMutationTargetFlag == 0 {
			t.Fatalf("%q: missing mutation target", test.source)
		}
		detail, ok := file.IR.StatementDetail(record.Detail)
		assignment, found := file.IR.Assignment(detail.Assignment)
		target, targetOK := file.IR.Operand(assignment.Target)
		value, valueOK := file.IR.Operand(assignment.Value)
		if !ok || !found || !targetOK || !valueOK || !target.Parsed() || !value.Parsed() || file.IR.Symbol(assignment.Operator) != test.op || file.IR.Text(target.Text) != test.target || file.IR.Text(value.Text) != test.value {
			t.Fatalf("%q: assignment=%#v target=%#v value=%#v", test.source, assignment, target, value)
		}
	}
}

func TestCompactAssignmentsKeepIndependentCallsAndOperands(t *testing.T) {
	sources := []model.SourceFile{
		{ID: 1, Path: macrosERH, Text: "#DEFINE SLOT 1\n", Encoding: string(UTF8)},
		{ID: 2, Path: mainERB, Text: "@MAIN\nUSER_A:SLOT <<= 0 && FIRST()\nUSER_S '= SECOND()\n", Encoding: string(UTF8)},
	}
	project, candidates := preprocessProject(model.NewProject([]string{macrosERH, mainERB}, sources), Request{}, nil)
	file := project.SourceView()[1]
	if len(candidates) != 0 {
		t.Fatalf("candidates = %#v", candidates)
	}
	for i, want := range []struct {
		target, op, call string
		excluded         bool
	}{
		{"USER_A:1", "<<=", "FIRST", true},
		{"USER_S", "'=", "SECOND", false},
	} {
		record, _ := file.IR.Statement(file.Lines[i+1].Statement)
		detail, ok := file.IR.StatementDetail(record.Detail)
		assignment, found := file.IR.Assignment(detail.Assignment)
		calls := file.IR.ExpressionCalls(detail.Calls)
		target, _ := file.IR.Operand(assignment.Target)
		if !ok || !found || file.IR.Text(target.Text) != want.target || file.IR.Symbol(assignment.Operator) != want.op || len(calls) != 1 || file.IR.Symbol(calls[0].Target) != want.call || calls[0].Excluded != want.excluded {
			t.Fatalf("line %d: target=%q op=%q text=%q calls=%#v", i+2, file.IR.Text(target.Text), file.IR.Symbol(assignment.Operator), file.IR.Text(record.Text), calls)
		}
	}
}
