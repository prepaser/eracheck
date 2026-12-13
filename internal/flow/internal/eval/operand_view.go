package eval

import (
	model "github.com/prepaser/eracheck/internal/model"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func ClassifyActual(o flowir.OperandIR) model.ActualOperand {
	node, ok := o.Node()
	if !ok {
		return model.ActualOperand{}
	}
	actual := model.ActualOperand{}
	switch node.Kind {
	case model.ExprName:
		actual.Kind = model.ActualName
	case model.ExprArray:
		actual.Kind = model.ActualElement
		if node.Count == 0 {
			actual.Kind = model.ActualWholeArray
		}
		actual.Suffix, actual.Exact = ConstantArraySuffixID(o.Arena, node)
	default:
		actual.Kind = model.ActualInvalid
	}
	if actual.Kind != model.ActualInvalid {
		name := flowir.ScopedVariableNameWithOwner(o.Arena.ArenaPolicy(), o.Arena.SymbolValue(node.Symbol()), "")
		if name == "" {
			return model.ActualOperand{Kind: model.ActualUnknown}
		}
		actual.Name = name
	}
	return actual
}

func classifyActuals(operands []flowir.OperandIR) []flowir.ActualIR {
	actuals := make([]flowir.ActualIR, len(operands))
	for i, operand := range operands {
		actuals[i] = flowir.ActualIR{Value: ClassifyActual(operand), Parsed: operand.Parsed}
	}
	return actuals
}

func TypedActualsIn(arena *flowir.Arena, raw []string) []flowir.ActualIR {
	return classifyActuals(flowir.TypedOperandsIn(arena, raw))
}
