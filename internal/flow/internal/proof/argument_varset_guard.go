package proof

import (
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
)

func (c abstractCheckContext) varSetGuardReady(at int, check *model.RuntimeDiagnostic, values []flowvalue.Value, state flowstate.Reader) bool {
	if check.GuardBuiltin != "CVARSET" || check.GuardOperands.Index != 4 {
		return true
	}
	if len(values) <= 3 || !values[3].IsConstant() || int32(values[3].Min) < 0 {
		return false
	}
	count, ok := state.LookupFact(flowstate.NewFactKey("CHARANUM"))
	return ok && count.Known() && int(int32(values[3].Min)) < count.Min && c.FactLineage().VerifyOrigin(at, "CHARANUM", count)
}
