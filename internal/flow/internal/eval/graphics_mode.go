package eval

import (
	"github.com/prepaser/eracheck/internal/model"

	contracts "github.com/prepaser/eracheck/internal/contracts"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func LegacyWinAPIGraphicsGuard(name string, state flowstate.Reader) bool {
	if state == nil || !model.LegacyWinAPIGraphicsGuardName(name) {
		return false
	}
	spec, ok := flowir.BuiltinSpecForPolicy(flowstate.ReaderIdentifierPolicy(state), name)
	if !ok || spec.Kind&contracts.BuiltinMethod == 0 || flowcertificate.AbstractBuiltinShadowed(state, name) || !BuiltinAvailableInState(name, state) {
		return false
	}
	value, ok := state.LookupFact(flowstate.NewFactKey(flowvalue.AbstractWinAPIDrawingModeFact))
	return ok && value.IsConstant() && value.Min == 1
}
