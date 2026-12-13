package execution

import (
	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/flow/internal/ir"
)

// OrderedNumeric identifies operations whose earlier steps can affect a later numeric read.
func (p Plan) OrderedNumeric(statement ir.Statement) bool {
	if p.Numeric == contracts.NumericBitArguments {
		return true
	}
	if assignment, ok := statement.CachedAssignment(); ok {
		return (Inspect(assignment.Target)|Inspect(assignment.Value))&Mutation != 0
	}
	if p.Numeric == contracts.NumericNone {
		return false
	}

	if expression := statement.CachedExpression(); expression.Parsed {
		if Inspect(expression)&Mutation != 0 {
			return true
		}
		if p.Numeric == contracts.NumericExpression {
			return false
		}
	}
	if operands, valid := statement.CachedEvaluatedOperandView(); valid && operands.Len() != 0 {
		mutated := false
		operands.Each(func(operand ir.OperandIR) bool {
			mutated = Inspect(operand)&Mutation != 0
			return !mutated
		})
		return mutated
	}
	// Missing typed operands may still be reconstructed by the verifier.
	return true
}
