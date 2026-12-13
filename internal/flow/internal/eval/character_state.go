package eval

import (
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

type characterSlotClassification uint8

const (
	characterSlotUnknown characterSlotClassification = iota
	characterSlotValid
	CharacterSlotInvalid
)

func ClassifyExactCharacterSlot(
	arg flowir.OperandIR,
	count flowvalue.Value,
	state flowstate.Reader,
) (flowvalue.Value, characterSlotClassification) {
	if !count.IsConstant() || !arg.Parsed {
		return flowvalue.Unknown(), characterSlotUnknown
	}
	value := EvalAbstractStateID(
		arg.Arena,
		arg.Expression,
		Context{Reader: state},
	)
	if !value.IsConstant() {
		return value, characterSlotUnknown
	}
	if value.Min < 0 || value.Min >= count.Min {
		return value, CharacterSlotInvalid
	}
	return value, characterSlotValid
}
