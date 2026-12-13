package eval

import (
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

type builtinAbstractEvaluator func(string, []flowvalue.Value, flowstate.Reader, flowvalue.Value, bool) flowvalue.Value
