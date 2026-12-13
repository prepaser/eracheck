package eval

import (
	"github.com/prepaser/eracheck/internal/contracts"
	flowexecution "github.com/prepaser/eracheck/internal/flow/internal/execution"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
)

// Replaying a guard against the post-state can turn a skipped write into an actual one.
func transferGuardedArray(context StateTransfer) flowexecution.Outcome {
	ir, state, operation := context.Statement, context.State, context.Plan.Operation
	args := ir.CachedOperands()
	operands := args.Slice()
	var result flowexecution.Outcome
	if operation == contracts.OpArraySort && (len(operands) < 2 || !SortHasRange(operands[1], ir.NamePolicy())) ||
		operation == contracts.OpArrayShift && len(operands) < 3 {
		result.InvalidateMutable = true
		return result
	}
	steps, _ := contracts.GuardedOperandSteps(operation, len(operands))
	for _, step := range steps {
		if step.Role == contracts.OperandMetadata {
			continue
		}
		arg := operands[step.Index]
		if !arg.Parsed || flowexecution.Inspect(arg)&flowexecution.Call != 0 && ExpressionHasUnsafeCall(arg.Arena, arg.Expression, state) {
			result.InvalidateMutable = true
			return result
		}
		result.Reached++
		if step.Role == contracts.OperandReference {
			target, ok := arg.Node()
			if !ok || target.Kind != model.ExprName && target.Kind != model.ExprArray {
				result.InvalidateMutable = true
				return result
			}
			if target.Kind == model.ExprArray {
				for _, index := range arg.Arena.ArgSpan(target.Left, target.Count) {
					evalAbstractMutableIDWithCompletion(arg.Arena, index, state, context.Runtime, model.StatementID(ir.Index()), &result.Completion)
					if result.Stops() {
						return result
					}
				}
			}
			continue
		}
		value := evalAbstractMutableIDWithCompletion(arg.Arena, arg.Expression, state, context.Runtime, model.StatementID(ir.Index()), &result.Completion)
		if result.Stops() {
			return result
		}
		if !value.IsConstant() && step.Index == 1 && operation == contracts.OpArrayShift {
			result.InvalidateMutable = true
			return result
		}
		if !value.IsConstant() {
			if operation == contracts.OpArrayShift && step.Index == 4 && flowexecution.Inspect(operands[2])&flowexecution.Mutation != 0 {
				result.InvalidateMutable = true
				return result
			}
			continue
		}
		switch contracts.GuardedOperandDecision(operation, step.Index, int32(value.Min)) {
		case contracts.OperandStop:
			return result
		case contracts.OperandReject:
			result.Completion = expr.CompletionFailed
			return result
		}
	}
	c := abstractBuiltinTransferContext{statement: ir, command: ir.Statement().Command, args: args, out: state, policy: flowstate.ReaderIdentifierPolicy(state), runtime: context.Runtime}
	c.Kill(0, true)
	return result
}
