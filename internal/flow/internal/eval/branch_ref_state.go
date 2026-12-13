package eval

import (
	"strings"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

type branchRefStateReader struct {
	values         flowvalue.Env
	source         flowstate.Reader
	formal, actual string
}

func (r branchRefStateReader) LookupFact(fact flowstate.FactKey) (flowvalue.Value, bool) {
	if value, ok := r.values[fact.Name]; ok {
		return value, true
	}
	if r.source != nil && r.formal != "" && strings.HasPrefix(fact.Name, r.formal) {
		return r.source.LookupFact(flowstate.NewFactKey(r.actual + strings.TrimPrefix(fact.Name, r.formal)))
	}
	return flowvalue.Value{}, false
}

func (r branchRefStateReader) RangeFacts(yield func(flowstate.FactKey, flowvalue.Value) bool) {
	for name, value := range r.values {
		if !yield(flowstate.NewFactKey(name), value) {
			return
		}
	}
	if r.source == nil || r.formal == "" {
		return
	}
	r.source.RangeFacts(func(fact flowstate.FactKey, value flowvalue.Value) bool {
		if !strings.HasPrefix(fact.Name, r.actual) {
			return true
		}
		name := r.formal + strings.TrimPrefix(fact.Name, r.actual)
		if _, ok := r.values[name]; ok {
			return true
		}
		return yield(flowstate.NewFactKey(name), value)
	})
}
