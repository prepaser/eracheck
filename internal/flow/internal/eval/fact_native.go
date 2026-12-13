package eval

import (
	model "github.com/prepaser/eracheck/internal/model"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func validExactCharacterDeletionState(
	args flowir.OperandView,
	count int,
	state flowstate.Reader,
) bool {
	if args.Len() == 0 || count < args.Len() {
		return false
	}
	seen := map[int]bool{}
	valid := true
	args.Each(func(arg flowir.OperandIR) bool {
		if !arg.Parsed {
			valid = false
			return false
		}
		value := EvalAbstractStateID(arg.Arena, arg.Expression, Context{Reader: state})
		if !value.IsConstant() || value.Min < 0 || value.Min >= count || seen[value.Min] {
			valid = false
			return false
		}
		seen[value.Min] = true
		return true
	})
	return valid
}

func FactComparisonConstraint(
	arena *flowir.Arena,
	node model.ExprNode,
	view flowstate.Reader,
) (string, string, flowvalue.Value, bool) {
	op := arena.SymbolValue(node.Symbol())
	if name, ok := factExprKey(arena, node.Left, view); ok {
		if value := EvalAbstractReaderID(arena, node.Right, view); value.Known() {
			return name, op, value, true
		}
	}
	if name, ok := factExprKey(arena, node.Right, view); ok {
		if value := EvalAbstractReaderID(arena, node.Left, view); value.Known() {
			return name, ReverseComparison(op), value, true
		}
	}
	return "", "", flowvalue.Unknown(), false
}

func factExprKey(arena *flowir.Arena, id model.ExprID, view flowstate.Reader) (string, bool) {
	if arena == nil || !arena.Contains(id) {
		return "", false
	}
	node := arena.NodeAt(id)
	if node.Kind == model.ExprName {
		if volatileSourceLine(arena, node) {
			return "", false
		}
		name := flowcertificate.ScopedVariableName(view, flowstate.ReaderIdentifierPolicy(view), arena.SymbolValue(node.Symbol()))
		return name, name != ""
	}
	if node.Kind == model.ExprArray {
		if volatileRandomArray(arena, node) {
			return "", false
		}
		return AbstractArrayKeyReaderID(arena, node, view)
	}
	return "", false
}

func RefinedComparisonValue(
	value flowvalue.Value,
	op string,
	limit flowvalue.Value,
	truth bool,
) (flowvalue.Value, bool) {
	return comparisonRefinement(value, op, limit, truth)
}
