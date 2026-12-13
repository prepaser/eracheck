package certificate

import (
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func AbstractBuiltinShadowed(state flowstate.Reader, name string) bool {
	if state == nil {
		return false
	}
	value, ok := state.LookupFact(flowstate.NewFactKey(flowvalue.AbstractUserFunctionPrefix + name))
	return ok && value.IsConstant() && value.Min != 0
}
