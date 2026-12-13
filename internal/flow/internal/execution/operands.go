package execution

import (
	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/flow/internal/ir"
	"github.com/prepaser/eracheck/internal/model"
)

type Features uint8

const (
	Mutation Features = 1 << iota
	Division
	Index
	Call
	Formatted
	opaque = Mutation | Division | Index | Call | Formatted
)

// Features conservatively select work. They cannot certify that a step executed.
func Inspect(operand ir.OperandIR) Features {
	if !operand.Parsed || operand.Arena == nil {
		return opaque
	}
	var buffer [16]model.ExprID
	pending := append(buffer[:0], operand.Expression)
	var features Features
	for len(pending) > 0 {
		last := len(pending) - 1
		id := pending[last]
		pending = pending[:last]
		if !operand.Arena.Contains(id) {
			return opaque
		}
		node := operand.Arena.NodeAt(id)
		switch node.Kind {
		case model.ExprName, model.ExprInteger:
		case model.ExprString:
			if node.Formatted() {
				return opaque
			}
		case model.ExprUnary:
			switch operand.Arena.SymbolValue(node.Symbol()) {
			case "++", "--", "++post", "--post":
				features |= Mutation
			}
			pending = append(pending, node.Left)
		case model.ExprBinary:
			switch operand.Arena.SymbolValue(node.Symbol()) {
			case "/", "%":
				features |= Division
			}
			pending = append(pending, node.Left, node.Right)
		case model.ExprConditional:
			pending = append(pending, node.Left, node.Right, node.Third)
		case model.ExprCall:
			// Invocation effects are applied through the callee summary. Numeric
			// replay handles explicit writes inside the actual arguments.
			features |= Call | Division | Index
			args := operand.Arena.ArgSpan(node.Left, node.Count)
			if len(args) != int(node.Count) {
				return opaque
			}
			pending = append(pending, args...)
		case model.ExprArray:
			features |= Index
			args := operand.Arena.ArgSpan(node.Left, node.Count)
			if len(args) != int(node.Count) {
				return opaque
			}
			pending = append(pending, args...)
		default:
			return opaque
		}
	}
	return features
}

func FixedOperands(operation contracts.Operation, all []ir.OperandIR, modern bool) ([]ir.OperandIR, bool) {
	steps, fixed := contracts.OperandSteps(operation, len(all), modern)
	if !fixed {
		return all, false
	}
	operands := make([]ir.OperandIR, 0, len(steps))
	for _, step := range steps {
		if step.Role != contracts.OperandIdentifier {
			operands = append(operands, all[step.Index])
		}
	}
	return operands, true
}

// Bit updates are applied after each successful bit argument, before the next read.
func UpdateBit(command string, current, bit int) int {
	value, ok := contracts.UpdateBit(command, current, bit)
	if !ok {
		panic("invalid bit operation")
	}
	return value
}

// BitConstruction checks every constant argument before the runtime reads
// the first bit. Dynamic range errors belong to ordered execution.
func BitConstruction(operands []ir.OperandIR) Outcome {
	for i := 1; i < len(operands); i++ {
		if value, known := ir.EvalOperandConst(operands[i], nil); known && (value < 0 || value >= 64) {
			return Failure(Construction, i)
		}
	}
	return Outcome{Phase: Construction}
}

func (p Plan) NumericOperand(i int) bool {
	switch p.Operation {
	case contracts.OpPower:
		return i < 3
	case contracts.OpBits:
		return true
	case contracts.OpFor:
		return i < 4
	case contracts.OpVarSet:
		return i >= 2 && i < 4
	case contracts.OpCVarSet:
		return i >= 3 && i < 5
	case contracts.OpArrayShift:
		return i == 1 || i >= 3 && i < 5
	case contracts.OpArrayRemove:
		return i > 0 && i < 3
	default:
		return false
	}
}

// SimpleScalarAssignment admits the fast path without resource effects.
func SimpleScalarAssignment(assignment ir.AssignmentIR) bool {
	target, targetOK := assignment.Target.Node()
	value, valueOK := assignment.Value.Node()
	if !targetOK || target.Kind != model.ExprName || !valueOK {
		return false
	}
	simple := func(node model.ExprNode) bool { return node.Kind == model.ExprName || node.Kind == model.ExprInteger }
	if simple(value) {
		return true
	}
	if value.Kind != model.ExprBinary {
		return false
	}
	return simple(assignment.Value.Arena.NodeAt(value.Left)) && simple(assignment.Value.Arena.NodeAt(value.Right))
}
