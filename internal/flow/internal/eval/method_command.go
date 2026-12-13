package eval

import (
	"github.com/prepaser/eracheck/internal/contracts"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
)

func methodCommandFallback(name string, state flowstate.Reader) (contracts.BuiltinSpec, bool) {
	spec, ok := flowir.LookupBuiltinSpec(name)
	if !ok || spec.Kind&contracts.BuiltinMethod == 0 {
		return contracts.BuiltinSpec{}, false
	}
	switch stateBuiltinEngine(state) {
	case "emuera-em":
		return spec, spec.EmueraEM && !spec.CommandEmueraEM
	case "emuera-1824":
		return spec, spec.Emuera1824 && !spec.CommandEmuera1824
	default:
		return spec, spec.EmueraEM && !spec.CommandEmueraEM || spec.Emuera1824 && !spec.CommandEmuera1824
	}
}

func transferMethodCommand(c abstractBuiltinTransferContext, spec contracts.BuiltinSpec) {
	proof := outputBuiltinEffectProof(c.command, Context{Reader: c.out, Editor: c.out, RuntimeProof: c.runtime, Statement: model.StatementID(c.statement.Index())})
	handled := applyOutputBuiltinEffects(c.command, c.args.Slice(), c.out, false, proof)
	if !handled && spec.Transfer != contracts.BuiltinTransferNone && spec.Transfer != contracts.BuiltinTransferMethodResult {
		applyAbstractBuiltinTransfer(c, spec.Transfer)
	}
	target := "RESULT"
	if spec.Return == contracts.BuiltinString {
		target = "RESULTS"
	}
	result := flowvalue.Unknown()
	if proof == pklineage.BuiltinOutputResultZero && c.command == "DT_SELECT" {
		result = flowvalue.Constant(0)
	}
	if spec.Foldable && BuiltinAvailableInState(c.command, c.out) && validBuiltinMethodCallCountForEngine(c.command, c.args.Len(), stateBuiltinEngine(c.out)) {
		args := make([]flowvalue.Value, c.args.Len())
		safe := true
		for i := range args {
			operand, ok := c.args.At(i)
			if !ok || !operand.Parsed || ExpressionHasUnsafeCall(operand.Arena, operand.Expression, c.out) {
				safe = false
				break
			}
			args[i] = c.Value(i)
			if !args[i].Tracked() {
				safe = false
				break
			}
		}
		if evaluator := abstractEvaluatorHandler(spec.Evaluator); safe && evaluator != nil {
			result = evaluator(c.command, args, c.out, flowvalue.Unknown(), false)
		}
	}
	flowstate.SetAbstractWriteFact(c.out, target, result)
}
