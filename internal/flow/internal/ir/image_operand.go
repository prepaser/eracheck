package ir

import "github.com/prepaser/eracheck/internal/model"

func NewImageOperandWithPolicy(source string, arena *Arena, syntax model.SyntaxPolicy) OperandIR {
	if arena == nil || arena.Store == nil {
		return OperandIR{}
	}
	id, ok := model.ParseExpressionWithPolicy(arena.Store, source, syntax)
	operand := OperandIR{raw: arena.AddSource(source), Arena: arena, Expression: id, Parsed: ok}
	if ok {
		node := arena.NodeAt(id)
		if node.Kind == model.ExprName || node.Kind == model.ExprArray {
			operand.symbol = arena.InternSymbol(Key(arena.SymbolValue(node.Symbol())))
			operand.Array = node.Kind == model.ExprArray
		}
	}
	return operand
}
