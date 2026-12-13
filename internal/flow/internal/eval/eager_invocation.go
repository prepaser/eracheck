package eval

import (
	contracts "github.com/prepaser/eracheck/internal/contracts"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
)

// builtinTransferMayApply reports commands whose abstract transfer consumes
// operands and can otherwise bypass invocation effects.
func BuiltinTransferMayApply(ir flowir.Statement) bool {
	command := ir.Statement().Command
	if spec, ok := flowir.LookupBuiltinSpec(command); ok && spec.Kind&contracts.BuiltinMethod != 0 &&
		(spec.Kind&contracts.BuiltinCommand == 0 || spec.EmueraEM && !spec.CommandEmueraEM || spec.Emuera1824 && !spec.CommandEmuera1824) {
		return true
	}
	return command == "SETVAR" || command == "VARSETEX" || command == "ALIGNMENT" ||
		BuiltinFlowTransfer(command) != contracts.BuiltinTransferNone
}

// builtinTransferTargetHasUnsafeCall identifies calls evaluated while finding
// a destination. Applying the outer transfer after such a call would resolve
// the destination against the post-call state, so fail closed instead.
func BuiltinTransferTargetHasUnsafeCall(ir flowir.Statement, state flowstate.Reader) bool {
	args := ir.CachedOperands()
	for _, index := range builtinTransferTargetIndexes(ir.Statement().Command) {
		operand, ok := args.At(index)
		if ok && ExpressionHasUnsafeCall(operand.Arena, operand.Expression, state) {
			return true
		}
	}
	return false
}

func builtinTransferTargetIndexes(command string) []int {
	switch command {
	case "SETVAR", "VARSETEX", "VARSET", "SETBIT", "CLEARBIT", "INVERTBIT":
		return []int{0}
	case "SWAP":
		return []int{0, 1}
	case "ARRAYCOPY":
		return []int{1}
	case "SPLIT":
		return []int{2, 3}
	case "HTML_TAGSPLIT":
		return []int{1, 2}
	default:
		return nil
	}
}
