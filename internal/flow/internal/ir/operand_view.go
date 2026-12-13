package ir

import (
	model "github.com/prepaser/eracheck/internal/model"
)

func (o OperandIR) Expr() Expr {
	if !o.Parsed || o.Arena == nil {
		return nil
	}
	return o.Arena.Expression(o.Expression)
}

func NewExecutionOperandIRIn(arena *Arena, raw string, policy model.SyntaxPolicy) OperandIR {
	if arena == nil || arena.Store == nil {
		return OperandIR{}
	}
	id, ok := model.ParseExecutionExpressionWithPolicy(arena.Store, raw, policy)
	operand := OperandIR{raw: arena.AddSource(raw), Arena: arena, Parsed: ok}
	if !ok {
		return operand
	}
	operand.Expression = id
	node := arena.NodeAt(id)
	switch node.Kind {
	case model.ExprName:
		operand.symbol = arena.InternSymbol(Key(arena.SymbolValue(node.Symbol())))
	case model.ExprArray:
		operand.symbol, operand.Array = arena.InternSymbol(Key(arena.SymbolValue(node.Symbol()))), true
	}
	return operand
}

func (o OperandIR) Node() (model.ExprNode, bool) {
	if !o.Parsed || o.Arena == nil || !o.Arena.Contains(o.Expression) {
		return model.ExprNode{}, false
	}
	return o.Arena.NodeAt(o.Expression), true
}

func (o OperandIR) Subexpression(id model.ExprID) OperandIR {
	return OperandIR{Arena: o.Arena, Expression: id, Parsed: o.Parsed && o.Arena != nil && o.Arena.Contains(id), subexpression: true}
}

func (o OperandIR) Name() string {
	if o.symbol == 0 || o.Arena == nil {
		return ""
	}
	return o.Arena.SymbolValue(o.symbol)
}

func (f FunctionIR) Statements(source Source) func(func(int, Statement) bool) {
	start := min(f.Declaration+1, source.LineCount())
	end := min(max(f.End, start), source.LineCount())
	return func(yield func(int, Statement) bool) {
		for i := start; i < end; i++ {
			if !yield(i-start, source.Line(i)) {
				return
			}
		}
	}
}
