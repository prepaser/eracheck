package eval

import (
	model "github.com/prepaser/eracheck/internal/model"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func BranchRefArithmeticFlow(operand flowir.OperandIR, f flowir.Function) bool {
	var visit func(model.ExprID) (int, bool)
	visit = func(id model.ExprID) (int, bool) {
		if operand.Arena == nil || !operand.Arena.Contains(id) {
			return 0, false
		}
		node := operand.Arena.NodeAt(id)
		switch node.Kind {
		case model.ExprInteger:
			return 0, true
		case model.ExprArray:
			index, _, ok := BranchRefSlotFlow(operand.Arena, id, f)
			return 1, ok && index == flowir.RefIndexForFunction(f)
		case model.ExprUnary:
			op := operand.Arena.SymbolValue(node.Symbol())
			count, ok := visit(node.Left)
			return count, ok && count == 0 && (op == "+" || op == "-")
		case model.ExprBinary:
			op := operand.Arena.SymbolValue(node.Symbol())
			if op != "+" && op != "-" && op != "*" {
				return 0, false
			}
			left, leftOK := visit(node.Left)
			right, rightOK := visit(node.Right)
			return left + right, leftOK && rightOK && left+right <= 1
		default:
			return 0, false
		}
	}
	count, ok := visit(operand.Expression)
	return ok && count == 1
}
