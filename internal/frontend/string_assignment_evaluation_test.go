package frontend

import "testing"

func TestStringAssignmentEvaluatedOperandsIncludeTargetAndAllValues(t *testing.T) {
	file, _ := preprocessFixture(`@MAIN
#DIMS S,2
S:1/0 '= TOSTR(1/0), "text"
`, Request{})
	record, _ := file.IR.Statement(file.Lines[2].Statement)
	detail, _ := file.IR.StatementDetail(record.Detail)
	operands := file.IR.Operands(detail.Evaluated)
	got := make([]string, len(operands))
	for i, operand := range operands {
		got[i] = file.IR.Text(operand.Text)
	}
	want := []string{"S:1/0", "TOSTR(1/0)", `"text"`}
	if len(got) != len(want) {
		t.Fatalf("evaluated operands = %#v, want %#v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("evaluated operand %d = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestStringAssignmentEvaluatedOperandsDoNotIncludeNumericAssignmentTarget(t *testing.T) {
	file, _ := preprocessFixture(`@MAIN
#DIM N
N = 1/0
`, Request{})
	record, _ := file.IR.Statement(file.Lines[2].Statement)
	detail, _ := file.IR.StatementDetail(record.Detail)
	operands := file.IR.Operands(detail.Evaluated)
	if len(operands) != 1 || file.IR.Text(operands[0].Text) != "1/0" {
		t.Fatalf("numeric assignment evaluated operands = %#v", operands)
	}
}
