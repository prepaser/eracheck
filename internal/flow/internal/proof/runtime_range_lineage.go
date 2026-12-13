package proof

import (
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func lineageValueIncluded(value, bound flowvalue.Value) bool {
	if flowvalue.SameProofValue(value, bound) {
		return true
	}
	return value.Known() && bound.Known() && value.Kind == flowvalue.IntervalValue && bound.Kind == flowvalue.IntervalValue &&
		value.Min >= bound.Min && value.Max <= bound.Max
}
