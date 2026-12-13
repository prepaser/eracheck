package engine

import (
	"maps"
	"slices"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

type refFrame struct {
	function string
	id       uint64
	args     []value.Value
	refs     map[string]terminalRefStorage
	state    map[string]value.Value
	methods  map[string]map[string]Value
}

type refEvaluation struct {
	frames []refFrame
	next   uint64
	calls  int
}

func (e *refEvaluation) hasOther(function string, id uint64) bool {
	for _, frame := range e.frames {
		if frame.function == function && frame.id != id {
			return true
		}
	}
	return false
}

func sameRefStorage(a, b map[string]terminalRefStorage) bool {
	if len(a) != len(b) {
		return false
	}
	for name, left := range a {
		right, ok := b[name]
		if !ok || left.base != right.base || left.kind != right.kind || left.scalar != right.scalar || !slices.Equal(left.sizes, right.sizes) {
			return false
		}
	}
	return true
}

func (e *terminalRefEvaluator) enter(args []value.Value) bool {
	if len(e.active.frames) >= 128 {
		return false
	}
	state := make(map[string]value.Value)
	prefix := e.localPrefix()
	for key, v := range e.values {
		if !strings.HasPrefix(key, "local:") || strings.HasPrefix(key, prefix) && !strings.HasPrefix(key, prefix+"dynamic:") {
			state[key] = v
		}
	}
	for _, storage := range e.refs {
		if storage.scalar && strings.HasPrefix(storage.base, "local:") {
			if v, ok := e.values[storage.base]; ok {
				state[storage.base] = v
			}
		}
	}
	frame := refFrame{function: e.function.CFG.FunctionIdentity, id: e.frame, args: slices.Clone(args), refs: maps.Clone(e.refs), state: state, methods: cloneMethodLocals(e.methods.locals)}
	for _, prior := range e.active.frames {
		if prior.function == frame.function && slices.Equal(prior.args, frame.args) && sameRefStorage(prior.refs, frame.refs) && maps.Equal(prior.state, frame.state) && sameMethodLocals(prior.methods, frame.methods) {
			return false
		}
	}
	e.active.frames = append(e.active.frames, frame)
	return true
}

func (e *terminalRefEvaluator) visibleWrite(key string) bool {
	if e.external || !strings.HasPrefix(key, e.localPrefix()) {
		return true
	}
	if strings.HasPrefix(key, e.localPrefix()+"dynamic:") {
		for name := range e.dynamic {
			if e.localKey(name) == key {
				return false
			}
		}
		return true
	}
	return e.active.hasOther(e.function.CFG.FunctionIdentity, e.frame)
}
