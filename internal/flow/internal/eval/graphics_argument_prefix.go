package eval

import (
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func GraphicsArgumentPrefix(name string, count int, valueAt func(int) flowvalue.Value) int {
	return pkexpr.GraphicsArgumentPrefix(name, count, func(index int) (pkvalue.Value, bool) {
		if valueAt == nil {
			return pkvalue.Unknown(), false
		}
		v := flowcertificate.KernelProofValue(valueAt(index))
		return v, v.Tracked()
	})
}

// A bound call may yield a range even when constant folding fails (e.g. RAND).
func staticGraphicsValue(arena *flowir.Arena, id model.ExprID) (pkvalue.Value, bool) {
	if arena == nil || !arena.Contains(id) {
		return pkvalue.Unknown(), false
	}
	if arena.ConstantBindings == nil && !literalExpressionID(arena, id) {
		return pkvalue.Unknown(), false
	}
	result := flowir.EvalConstantResultID(arena, id, nil)
	if result.Blocked || result.State == flowir.ConstFault {
		return pkvalue.Unknown(), false
	}
	if result.State == flowir.ConstKnown {
		return pkvalue.Constant(result.Value), true
	}
	v := flowcertificate.KernelProofValue(EvalAbstractID(arena, id, nil))
	return v, v.Known()
}

func graphicsProfile(arena *flowir.Arena, reader flowstate.Reader) pkvalue.EngineProfile {
	if reader == nil && arena != nil && arena.ConstantBindings != nil && arena.ConstantBindings.Engine == "emuera-em" {
		return pkvalue.EngineEmueraEM
	}
	return flowcertificate.KernelProofProfile(reader)
}

func graphicsOperandValue(args []flowir.OperandIR, index int, state flowstate.Reader, previous []evaluatedExpressionValue) (pkvalue.Value, bool) {
	if previous != nil {
		if index >= len(previous) {
			return pkvalue.Unknown(), false
		}
		v := flowcertificate.KernelProofValue(previous[index].value)
		return v, v.Tracked()
	}
	operand := args[index]
	if v, ok := staticGraphicsValue(operand.Arena, operand.Expression); ok {
		return v, true
	}
	if state == nil {
		return pkvalue.Unknown(), false
	}
	for _, earlier := range args[:index+1] {
		if ExpressionHasStateMutation(earlier.Arena, earlier.Expression) || ExpressionHasUnsafeCall(earlier.Arena, earlier.Expression, state) {
			return pkvalue.Unknown(), false
		}
	}
	v := flowcertificate.KernelProofValue(EvalAbstractReaderID(operand.Arena, operand.Expression, state))
	return v, v.Tracked()
}
