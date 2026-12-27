package cfg

import (
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"github.com/prepaser/eracheck/internal/proofkernel/lineage"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

type States struct {
	correlated   map[int]flowvalue.Env
	alternatives map[int]map[string][]lineage.Value
	maps         []flowvalue.Env
	facts        []flowstate.FactState
	smalls       []*floweval.SmallStateView
	reached      []bool
	interner     *flowstate.FactInterner
	authority    *flowcall.Lookup
	NamePolicy   pkpolicy.NamePolicy `json:"-"`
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
	if t.smalls != nil {
		return len(t.smalls)
	}
	return len(t.facts)
}

func (t States) Reader(index int) (flowstate.Reader, bool) {
	base, ok := t.baseReader(index)
	if ok && t.correlated[index] != nil {
		return floweval.OverlayStateReader{Parent: base, Values: t.correlated[index]}, true
	}
	return base, ok
}

func (t *States) RefineCorrelations(cfg lineage.CFGCertificate, nodes []Node) []int {
	uncertain := func(at int) bool {
		return nodes[at].UncertainOperands || CfgNodeIR(nodes[at]).ConditionalPresence()
	}
	return lineage.CorrelatedScalars(cfg, uncertain, func(at int, name string, number int) {
		state, reached := t.baseReader(at)
		if !reached {
			return
		}
		value := flowvalue.WithAbstractDependency(flowvalue.Constant(number), flowvalue.AbstractRangeProof, name)
		if old, found := state.LookupFact(flowstate.NewFactKey(name)); found && old.IsConstant() {
			if old.Min != number {
				return
			}
			value = old
		}
		if t.correlated == nil {
			t.correlated = make(map[int]flowvalue.Env)
		}
		if t.correlated[at] == nil {
			t.correlated[at] = make(flowvalue.Env)
		}
		t.correlated[at][name] = value
	}, func(at int, name string, values []lineage.Value) {
		if t.alternatives == nil {
			t.alternatives = make(map[int]map[string][]lineage.Value)
		}
		if t.alternatives[at] == nil {
			t.alternatives[at] = make(map[string][]lineage.Value)
		}
		t.alternatives[at][name] = values
	})
}

// Read only facts established by the branch replay. An unknown value on one
// path must never inherit the merged value from another analysis.
func (t States) CorrelatedPaths(at int) []floweval.OverlayStateReader {
	var paths []floweval.OverlayStateReader
	for name, values := range t.alternatives[at] {
		if paths == nil {
			paths = make([]floweval.OverlayStateReader, len(values))
			for i := range paths {
				paths[i] = floweval.OverlayStateReader{Parent: floweval.MapStateView{Values: t.correlated[at], NamePolicy: t.NamePolicy}, Values: make(flowvalue.Env)}
			}
		}
		for i, v := range values {
			if v.Known() {
				paths[i].Values[name] = flowvalue.WithAbstractDependency(flowvalue.Interval(v.Min, v.Max), flowvalue.AbstractRangeProof, name)
			}
		}
	}
	return paths
}

func (t States) ProvesCorrelation(at int, name string, value flowvalue.Value) bool {
	exact, ok := t.correlated[at][name]
	return ok && value.IsConstant() && value.Min == exact.Min
}

func (t States) baseReader(index int) (flowstate.Reader, bool) {
	if index < 0 || index >= t.Len() {
		return nil, false
	}
	if t.maps != nil {
		if t.maps[index] == nil {
			return nil, false
		}
		return floweval.MapStateView{Values: t.maps[index], Authority: t.authority, NamePolicy: t.NamePolicy}, true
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
	if t.smalls != nil {
		return materializeSmallStates(t.smalls, t.reached)
	}
	return materializeFactStates(t.facts, t.reached, t.interner)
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
