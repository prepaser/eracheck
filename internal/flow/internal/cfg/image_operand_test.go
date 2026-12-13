package cfg

import (
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	"github.com/prepaser/eracheck/internal/model"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestNormalizePrintImageOperands(t *testing.T) {
	namePolicy := pkpolicy.NamePolicy{Variables: pkpolicy.NameMatchExact, Configured: true}
	bindings := flowir.NewConstantCallBindings(nil, "emuera-em", namePolicy, true, nil)
	allowed := model.DefaultSyntaxPolicy()
	frame := &Frame{Engine: "emuera-em", SyntaxPolicy: allowed, ConstantBindings: bindings}
	ir := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement("PRINT_IMG \"x\",USER_X\u3000+\u30001PX,USER_XPX,1px"))
	span := frame.EvaluatedOperands(ir, false)
	operands := frame.Span(span, ir)
	if len(operands) != 4 {
		t.Fatalf("operands = %+v", operands)
	}
	got := operands[1]
	if !got.Parsed || got.Source() != "USER_X\u3000+\u30001" || got.Arena.ConstantBindings != bindings || got.Arena.ArenaPolicy() != namePolicy {
		t.Fatalf("normalized operand = %+v, source = %q", got, got.Source())
	}
	if operands[2].Source() != "USER_XPX" || !operands[2].Parsed || !operands[3].Parsed || operands[3].Arena != got.Arena {
		t.Fatalf("identifier or scratch arena changed: %+v", operands)
	}
	frame.Reset()
	frame.SyntaxPolicy.AllowFullWidthSpace = false
	span = frame.EvaluatedOperands(ir, false)
	if operand := frame.Span(span, ir)[1]; operand.Parsed {
		t.Fatalf("normalized disallowed whitespace: %+v", operand)
	}
	first := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement(`PRINT_IMG (1/0)px,1`))
	span = frame.EvaluatedOperands(first, false)
	if operand := frame.Span(span, first)[0]; operand.Parsed {
		t.Fatalf("normalized image name: %+v", operand)
	}
}

func TestNormalizeImagePreservesSourceArena(t *testing.T) {
	policy := pkpolicy.NamePolicy{Variables: pkpolicy.NameMatchExact, Configured: true}
	input := flowir.NewExprArena()
	input.NamePolicy = policy
	name := flowir.NewOperandIRIn(input, `"x"`)
	image := flowir.NewOperandIRIn(input, "MixedName PX")
	before := input.NodeCount()
	frame := &Frame{Engine: "emuera-em", SyntaxPolicy: model.DefaultSyntaxPolicy()}
	span := frame.AppendOperands([]flowir.OperandIR{name, frame.ParsedOperand(image)})
	span = frame.normalizeImageOperands(span, flowir.Statement{})
	got := frame.Span(span, flowir.Statement{})[1]
	if !got.Parsed || got.Arena == input || got.Arena.ArenaPolicy() != policy || input.NodeCount() != before {
		t.Fatalf("source arena or policy changed: %+v", got)
	}
}
