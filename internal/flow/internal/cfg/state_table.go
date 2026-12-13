package cfg

import (
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

type States struct {
	maps       []flowvalue.Env
	facts      []flowstate.FactState
	overlays   []floweval.OverlayStateView
	smalls     []*floweval.SmallStateView
	reached    []bool
	interner   *flowstate.FactInterner
	authority  *flowcall.Lookup
	NamePolicy pkpolicy.NamePolicy `json:"-"`
}

func smallStateTable(
	states []*floweval.SmallStateView,
	reached []bool,
	authority ...*flowcall.Lookup,
) States {
	table := States{smalls: states, reached: reached, authority: FirstSummaryAuthority(authority)}
	for _, state := range states {
		if state != nil {
			state.Authority = table.authority
		}
	}
	return table
}

func mapStateTable(states []flowvalue.Env, authority ...*flowcall.Lookup) States {
	return States{maps: states, authority: FirstSummaryAuthority(authority)}
}

func factStateTable(
	states []flowstate.FactState,
	reached []bool,
	interner *flowstate.FactInterner,
	authority ...*flowcall.Lookup,
) States {
	return States{
		facts: states, reached: reached, interner: interner, authority: FirstSummaryAuthority(authority),
	}
}

func overlayStateTable(
	states []floweval.OverlayStateView,
	reached []bool,
	authority ...*flowcall.Lookup,
) States {
	return States{overlays: states, reached: reached, authority: FirstSummaryAuthority(authority)}
}

func FirstSummaryAuthority(values []*flowcall.Lookup) *flowcall.Lookup {
	if len(values) == 0 {
		return nil
	}
	return values[0]
}

func (t States) Len() int {
	if t.maps != nil {
		return len(t.maps)
	}
	if t.overlays != nil {
		return len(t.overlays)
	}
	if t.smalls != nil {
		return len(t.smalls)
	}
	return len(t.facts)
}

func (t States) Reader(index int) (flowstate.Reader, bool) {
	if index < 0 || index >= t.Len() {
		return nil, false
	}
	if t.maps != nil {
		if t.maps[index] == nil {
			return nil, false
		}
		return floweval.MapStateView{Values: t.maps[index], Authority: t.authority, NamePolicy: t.NamePolicy}, true
	}
	if t.overlays != nil {
		if index >= len(t.reached) || !t.reached[index] {
			return nil, false
		}
		state := t.overlays[index]
		state.Authority = t.authority
		return state, true
	}
	if t.smalls != nil {
		if index >= len(t.reached) || !t.reached[index] {
			return nil, false
		}
		return t.smalls[index], true
	}
	if index >= len(t.reached) || !t.reached[index] {
		return nil, false
	}
	return floweval.FactStateView{
		State: &t.facts[index], Interner: t.interner, Authority: t.authority, NamePolicy: t.NamePolicy,
	}, true
}

func (t *States) Clear(index int) {
	if index < 0 || index >= t.Len() {
		return
	}
	if t.maps != nil {
		t.maps[index] = nil
		return
	}
	if t.overlays != nil {
		t.overlays[index] = floweval.OverlayStateView{}
		t.reached[index] = false
		return
	}
	if t.smalls != nil {
		t.smalls[index] = nil
		t.reached[index] = false
		return
	}
	t.facts[index] = flowstate.FactState{}
	t.reached[index] = false
}

func (t States) Borrowed() []flowvalue.Env {
	if t.maps != nil {
		return t.maps
	}
	if t.overlays != nil {
		return materializeOverlayStates(t.overlays, t.reached)
	}
	if t.smalls != nil {
		return materializeSmallStates(t.smalls, t.reached)
	}
	return materializeFactStates(t.facts, t.reached, t.interner)
}

func (t States) Detached() []flowvalue.Env {
	if t.maps == nil {
		return t.Borrowed()
	}
	out := make([]flowvalue.Env, len(t.maps))
	for i, state := range t.maps {
		if state != nil {
			out[i] = flowvalue.CloneEnv(state)
		}
	}
	return out
}

func materializeOverlayStates(states []floweval.OverlayStateView, reached []bool) []flowvalue.Env {
	out := make([]flowvalue.Env, len(states))
	for i := range states {
		if i < len(reached) && reached[i] {
			out[i] = states[i].MaterializeAbstractState()
		}
	}
	return out
}

func materializeSmallStates(states []*floweval.SmallStateView, reached []bool) []flowvalue.Env {
	out := make([]flowvalue.Env, len(states))
	for i, state := range states {
		if i < len(reached) && reached[i] {
			out[i] = state.MaterializeAbstractState()
		}
	}
	return out
}

func materializeFactStates(states []flowstate.FactState, reached []bool, interner *flowstate.FactInterner) []flowvalue.Env {
	out := make([]flowvalue.Env, len(states))
	for i := range states {
		if i < len(reached) && reached[i] {
			out[i] = states[i].Materialize(interner)
		}
	}
	return out
}
