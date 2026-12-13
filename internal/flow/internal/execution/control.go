package execution

import (
	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/flow/internal/ir"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

// ControlOperands returns operands in runtime order, before value-dependent
// CASE selection. The FOR counter is addressed after its start expression.
func ControlOperands(plan Plan, evaluated []ir.OperandIR, clauses []ir.CaseClauseIR) ([]ir.OperandIR, bool) {
	switch plan.Operation {
	case contracts.OpFor:
		if len(evaluated) < 3 {
			return evaluated, true
		}
		steps, _ := contracts.GuardedOperandSteps(contracts.OpFor, len(evaluated))
		ordered := make([]ir.OperandIR, len(steps))
		for i, step := range steps {
			ordered[i] = evaluated[step.Index]
		}
		return ordered, true
	case contracts.OpCase:
		var operands []ir.OperandIR
		for _, clause := range clauses {
			operands = append(operands, clause.Values...)
		}
		return operands, true
	default:
		return nil, false
	}
}

// FirstControlZero identifies first-entry checks that have a source verifier.
func (p Plan) FirstControlZero() bool {
	switch p.Operation {
	case contracts.OpWhile, contracts.OpRepeat, contracts.OpCase, contracts.OpFor:
		return true
	default:
		return false
	}
}

// MayDivide keeps first-entry verification focused on expressions that can
// contain a division. Unparsed or formatted expressions remain uncertain.
func (p Plan) MayDivide(statement ir.Statement) bool {
	switch p.Operation {
	case contracts.OpCase:
		clauses := statement.CachedCaseClauses()
		if len(clauses) == 0 {
			return true
		}
		for _, clause := range clauses {
			if clause.Operator == "/" || clause.Operator == "%" {
				return true
			}
			for _, operand := range clause.Values {
				if Inspect(operand)&Division != 0 {
					return true
				}
			}
		}
	case contracts.OpFor:
		operands := statement.CachedOperands().Slice()
		if len(operands) == 0 {
			return true
		}
		for _, operand := range operands {
			if Inspect(operand)&Division != 0 {
				return true
			}
		}
	case contracts.OpWhile, contracts.OpRepeat:
		return Inspect(statement.CachedExpression())&Division != 0
	}
	return false
}

// ReachedCaseOperands follows CASE clauses until the selected value matches or
// an operand cannot be established. evaluate applies each operand's effects.
func ReachedCaseOperands(clauses []ir.CaseClauseIR, selected int, known bool, resolve func(ir.OperandIR) ir.OperandIR, evaluate func(ir.OperandIR) (int, bool)) []ir.OperandIR {
	var evaluated []ir.OperandIR
	EvaluateCase(clauses, selected, known, resolve, evaluate, func(operand ir.OperandIR) { evaluated = append(evaluated, operand) })
	return evaluated
}

// EvaluateCase returns a definite match only after all reached operands complete.
func EvaluateCase(clauses []ir.CaseClauseIR, selected int, known bool, resolve func(ir.OperandIR) ir.OperandIR, evaluate func(ir.OperandIR) (int, bool), reached func(ir.OperandIR)) (bool, bool) {
	if len(clauses) == 0 {
		return false, false
	}
	for _, clause := range clauses {
		if len(clause.Values) == 0 || len(clause.Values) > 2 {
			return false, false
		}
		first := clause.Values[0]
		if resolve != nil {
			first = resolve(first)
		}
		if reached != nil {
			reached(first)
		}
		firstValue, firstKnown := evaluate(first)
		if !known || !firstKnown {
			return false, false
		}
		if clause.Comparison {
			operator := clause.Operator
			if operator == "=" {
				operator = "=="
			}
			result, valid := value.IntBinary(operator, selected, firstValue)
			if !valid {
				return false, false
			}
			if result != 0 {
				return true, true
			}
			continue
		}
		if len(clause.Values) == 1 {
			if selected == firstValue {
				return true, true
			}
			continue
		}
		if selected < firstValue {
			continue
		}
		second := clause.Values[1]
		if resolve != nil {
			second = resolve(second)
		}
		if reached != nil {
			reached(second)
		}
		upper, upperKnown := evaluate(second)
		if !upperKnown {
			return false, false
		}
		if selected <= upper {
			return true, true
		}
	}
	return false, true
}
