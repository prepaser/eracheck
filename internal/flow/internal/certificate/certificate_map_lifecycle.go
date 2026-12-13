package certificate

import (
	"github.com/prepaser/eracheck/internal/contracts"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func MapLifecycleExactOperationResult(transfer contracts.BuiltinResourceOperation, present flowvalue.Value) (flowvalue.Value, bool) {
	if !present.IsConstant() {
		return flowvalue.Unknown(), false
	}
	if present.Min == 0 {
		switch transfer {
		case contracts.BuiltinResourceMapGet:
			return flowvalue.StringConstant(""), true
		case contracts.BuiltinResourceMapHas, contracts.BuiltinResourceMapSet, contracts.BuiltinResourceMapRemove,
			contracts.BuiltinResourceMapSize, contracts.BuiltinResourceMapClear:
			return flowvalue.Constant(-1), true
		}
	}
	if present.Min == 1 {
		switch transfer {
		case contracts.BuiltinResourceMapHas:
			return flowvalue.Interval(0, 1), true
		case contracts.BuiltinResourceMapSet, contracts.BuiltinResourceMapRemove, contracts.BuiltinResourceMapClear:
			return flowvalue.Constant(1), true
		case contracts.BuiltinResourceMapSize:
			return flowvalue.Interval(0, flowir.IntMax()), true
		}
	}
	return flowvalue.Unknown(), false
}
