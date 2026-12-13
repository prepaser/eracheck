package eval

import (
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func GraphicsArgumentPrefix(name string, count int, valueAt func(int) flowvalue.Value) int {
	return pkexpr.GraphicsArgumentPrefix(name, count, func(index int) (pkvalue.Value, bool) {
		if valueAt == nil {
			return pkvalue.Unknown(), false
		}
		value := valueAt(index)
		switch value.Kind {
		case flowvalue.IntervalValue:
			return pkvalue.Interval(value.Min, value.Max), true
		case flowvalue.StringValue:
			return pkvalue.String(value.Text), true
		default:
			return pkvalue.Unknown(), false
		}
	})
}
