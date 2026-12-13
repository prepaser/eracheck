package execution

import (
	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/flow/internal/ir"
)

// InputPlan describes runtime input argument handling after command binding.
type InputPlan struct {
	kind contracts.InputKind
}

func Input(command string) InputPlan {
	return InputPlan{kind: contracts.ExecutionFor(ir.Key(command)).Input}
}

func (p InputPlan) Valid() bool { return p.kind != contracts.InputNone }

func (p InputPlan) Timed() bool {
	return p.kind == contracts.InputTimedNumber || p.kind == contracts.InputTimedString
}

func (p InputPlan) StringInput() bool {
	return p.kind == contracts.InputString || p.kind == contracts.InputTimedString
}

// ModernTimedIndexes follows the modern runtime's timed-input evaluation order.
func (p InputPlan) ModernTimedIndexes(count int) ([5]int, int) {
	return contracts.TimedInputIndexes(p.kind, count, true)
}

func (p InputPlan) RepeatedOperands() (int, [2]int) {
	if p.Timed() {
		return 5, [2]int{1, 4}
	}
	return 2, [2]int{0, 1}
}

func (p InputPlan) CommonMutationOperand() int {
	if p.Timed() {
		return 4
	}
	return 1
}
