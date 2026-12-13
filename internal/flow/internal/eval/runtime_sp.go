package eval

import (
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
)

func RuntimeSPCharacters(state flowstate.Reader) model.TriState {
	if state == nil {
		return model.TriUnknown
	}
	value, ok := state.LookupFact(flowstate.NewFactKey(flowvalue.AbstractSPCharacters))
	if !ok || !value.IsConstant() {
		return model.TriUnknown
	}
	switch value.Min {
	case 0:
		return model.TriDisabled
	case 1:
		return model.TriEnabled
	default:
		return model.TriUnknown
	}
}
