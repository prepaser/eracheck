package frontend

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestRangeOutputCommandsRetainGuardedOperands(t *testing.T) {
	request := Request{ExpressionPolicies: map[string]model.ExpressionPolicy{
		"PRINTSL": {Mode: model.ExpressionEvaluationWhole},
		"PRINTV":  {Mode: model.ExpressionEvaluationTopLevel},
	}}
	for _, command := range []string{"PRINTSL", "PRINTV"} {
		t.Run(command, func(t *testing.T) {
			file, _ := preprocessFixture("@MAIN\n"+command+" I < 0 ? \"\" # VALUES:I\n", request)
			record, _ := file.IR.Statement(file.Lines[1].Statement)
			detail, ok := file.IR.StatementDetail(record.Detail)
			operands := file.IR.Operands(detail.Evaluated)
			if !ok || len(operands) != 1 || !operands[0].Parsed() || file.IR.Text(operands[0].Text) != `I < 0 ? "" # VALUES:I` {
				t.Fatalf("record=%+v operands=%+v", record, operands)
			}
			root, rootOK := file.IR.Expr(operands[0].Expr)
			condition, conditionOK := file.IR.Expr(root.Left)
			left, leftOK := file.IR.Expr(condition.Left)
			right, rightOK := file.IR.Expr(condition.Right)
			array, arrayOK := file.IR.Expr(root.Third)
			args := file.IR.ExprArgs(array)
			if !rootOK || root.Kind != model.ExprConditional || !conditionOK || condition.Kind != model.ExprBinary || file.IR.Symbol(condition.Symbol()) != "<" || !leftOK || left.Kind != model.ExprName || file.IR.Symbol(left.Symbol()) != "I" || !rightOK || right.Kind != model.ExprInteger || right.Integer() != 0 || !arrayOK || array.Kind != model.ExprArray || file.IR.Symbol(array.Symbol()) != "VALUES" || len(args) != 1 {
				t.Fatalf("guarded expression: root=%+v condition=%+v left=%+v right=%+v array=%+v args=%v", root, condition, left, right, array, args)
			}
			index, indexOK := file.IR.Expr(args[0])
			if !indexOK || index.Kind != model.ExprName || file.IR.Symbol(index.Symbol()) != "I" {
				t.Fatalf("array index = %+v", index)
			}
		})
	}
}

func TestPrintStringRetainsFormattedExpressionOperands(t *testing.T) {
	request := Request{ExpressionPolicies: map[string]model.ExpressionPolicy{
		"PRINTS": {Mode: model.ExpressionEvaluationWhole},
		"PRINTL": {Mode: model.ExpressionEvaluationNone},
	}}
	for _, test := range []struct {
		command   string
		wantInner bool
	}{
		{"PRINTS", true}, {"PRINTL", false},
	} {
		t.Run(test.command, func(t *testing.T) {
			file, _ := preprocessFixture("@MAIN\n"+test.command+` @"{-+USER_X}"`+"\n", request)
			record, _ := file.IR.Statement(file.Lines[1].Statement)
			detail, _ := file.IR.StatementDetail(record.Detail)
			found := false
			for _, operand := range file.IR.Operands(detail.Evaluated) {
				found = found || file.IR.Text(operand.Text) == "-+USER_X"
			}
			if found != test.wantInner {
				t.Fatalf("inner expression present=%v, want=%v", found, test.wantInner)
			}
		})
	}
}
