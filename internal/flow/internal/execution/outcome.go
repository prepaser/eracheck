package execution

import "github.com/prepaser/eracheck/internal/proofkernel/expr"

// A failed proof search leaves completion unknown. It cannot establish normal execution.
func Check(phase Phase, failed bool) Outcome {
	if failed {
		return Failure(phase, 0)
	}
	return Outcome{Phase: phase}
}

func FromNumeric(result expr.OrderedOutcome) Outcome {
	reached := 0
	if result.Completion == expr.CompletionFailed {
		reached = result.Failure.Operand + 1
	}
	return Outcome{Completion: result.Completion, Reached: reached}
}

// Precedes compares verified failures within the same evaluation generation.
// A zero step count is an unspecified position within the phase.
func (o Outcome) Precedes(other Outcome) bool {
	if !o.Failed() {
		return false
	}
	if !other.Failed() || o.Phase != other.Phase {
		return !other.Failed() || o.Phase == Construction
	}
	if o.BeforeOperands != other.BeforeOperands {
		return o.BeforeOperands
	}
	return o.Reached > 0 && other.Reached > 0 && o.Reached < other.Reached
}

type Continuation uint8

const (
	Keep Continuation = iota
	Remove
	SkipOnly
)

// A display guard bypasses runtime evaluation but never bypasses construction.
func (o Outcome) Continuation(definitelyRun, definitelySkipped bool) Continuation {
	if !o.Stops() {
		return Keep
	}
	if o.Phase == Construction || definitelyRun {
		return Remove
	}
	if definitelySkipped {
		return Keep
	}
	return SkipOnly
}
