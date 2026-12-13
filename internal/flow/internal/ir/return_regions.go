package ir

func (r ExprRef) Operand() OperandIR {
	return OperandIR{Arena: r.Arena, Expression: r.ID, Parsed: r.ID != 0}
}
