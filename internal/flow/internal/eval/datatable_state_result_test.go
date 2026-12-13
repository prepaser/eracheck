package eval

import (
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func TestDataTableStateResultRequiresCertifiedLifecycle(t *testing.T) {
	ir := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement(`DT_COLUMN_LENGTH "missing"`))
	state := MapStateView{Values: abstractEnv{
		abstractEmueraEMProfileFact: constant(1),
		"$STATE:DT:missing":         constant(0),
	}}
	result, ok := transferResourceStateResultOperandView(ir.Statement().Command, ir.CachedOperands(), state, ir.Statement().Text)
	if !ok || !result.IsConstant() || result.Min != -1 {
		t.Fatalf("absent DataTable result = %#v, %v; want -1, true", result, ok)
	}
}
