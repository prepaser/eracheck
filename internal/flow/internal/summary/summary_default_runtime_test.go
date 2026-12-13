package summary

import (
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestCanonicalParameterReturnRejectsImplicitDefaultBarrier(t *testing.T) {
	operand := flowir.NewOperandIRIn(nil, "ARG")
	plan := flowcall.FunctionReturnPlan{
		ParameterValid:   true,
		ParameterDefault: true,
		ParameterReturns: []flowir.ExprRef{{Arena: operand.Arena, ID: operand.Expression}},
	}
	function := flowir.Function{
		Name: "F", ParamNames: []string{"ARG"}, ParamDefaults: []string{"1"}, ParamRefs: []bool{false},
	}
	if _, ok := canonicalParameterReturn(plan, function, nil, func(string) bool { return true }, pkpolicy.NamePolicy{}); ok {
		t.Fatal("formal default bypassed the implicit-return barrier")
	}
}
