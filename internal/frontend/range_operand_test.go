package frontend

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestRangeOutputOperandsRetainOnlyGuardedExpressions(t *testing.T) {
	request := Request{ExpressionPolicies: map[string]model.ExpressionPolicy{
		"PRINTS": {Mode: model.ExpressionEvaluationWhole},
	}}
	for _, test := range []struct {
		source string
		parsed bool
	}{
		{`I < 0 ? "" # NAMES:I`, true},
		{`I >= 0 && VALUES:I`, true},
		{`NAMES:I`, false},
		{`I ? NAMES:`, false},
	} {
		file, _ := preprocessFixture("@MAIN\nPRINTS "+test.source+"\n", request)
		record, _ := file.IR.Statement(file.Lines[1].Statement)
		detail, _ := file.IR.StatementDetail(record.Detail)
		operands := file.IR.Operands(detail.Evaluated)
		if len(operands) != 1 || (operands[0].Flags&model.OperandParsed != 0) != test.parsed || file.IR.Text(operands[0].Text) != test.source {
			t.Fatalf("source=%q: operands=%+v", test.source, operands)
		}
	}
}
