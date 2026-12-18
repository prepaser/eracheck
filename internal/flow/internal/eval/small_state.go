package eval

import (
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"strings"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

type SmallStateView struct {
	flowstate.SmallStateStorage
	Authority  *flowcall.Lookup    `json:"-"`
	NamePolicy pkpolicy.NamePolicy `json:"-"`
}

func (v SmallStateView) IdentifierPolicy() pkpolicy.NamePolicy { return v.NamePolicy }

func (v SmallStateView) LookupSummary(name string) (pksummary.SummaryCallCapability, bool) {
	return v.Authority.LookupSummary(name)
}

func (v SmallStateView) LookupSummaryEntry(name string) (pksummary.SummaryCallCapability, bool) {
	return v.Authority.LookupSummaryEntry(name)
}

func (v SmallStateView) LookupBranchReturn(name string) (*flowcall.BranchPlan, bool) {
	return v.Authority.LookupBranchReturn(name)
}

func (v SmallStateView) LookupExistCSV() (proofsource.ExistCSVCapability, bool) {
	return v.Authority.LookupExistCSV()
}

func newSmallState(initial flowvalue.Env, policies ...pkpolicy.NamePolicy) SmallStateView {
	interner := flowstate.NewFactInterner()
	interner.Immutable = ImmutableAbstractEnv(initial)
	arena := &flowstate.SmallStateArena{Interner: interner}
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	view := SmallStateView{
		SmallStateStorage: flowstate.SmallStateStorage{Arena: arena},
		NamePolicy:        policy,
	}
	for name, value := range initial {
		if !flowvalue.ImmutableAbstractName(name) {
			view.SetFact(flowstate.NewFactKey(name), value)
		}
	}
	return view
}

func NewSmallStateWithAuthority(initial flowvalue.Env, authority *flowcall.Lookup, policy pkpolicy.NamePolicy) SmallStateView {
	state := newSmallState(initial, policy)
	state.Authority = authority
	return state
}

func (v SmallStateView) LookupFact(key flowstate.FactKey) (flowvalue.Value, bool) {
	name := flowvalue.StateFactName(v.NamePolicy, key.Name)
	return v.Lookup(name)
}

func (v SmallStateView) RangeFacts(yield func(flowstate.FactKey, flowvalue.Value) bool) {
	v.SmallStateStorage.RangeFacts(yield)
}

func (v *SmallStateView) SetFact(key flowstate.FactKey, value flowvalue.Value) {
	name := flowvalue.StateFactName(v.NamePolicy, key.Name)
	if name == "" && key.Name != "" {
		return
	}
	if flowvalue.ImmutableAbstractName(name) {
		return
	}
	v.Set(name, value)
}

func (v *SmallStateView) DeleteFact(key flowstate.FactKey) {
	v.Delete(flowvalue.StateFactName(v.NamePolicy, key.Name))
}

func (v *SmallStateView) InvalidateFactFamily(family flowstate.FactFamily) {
	v.DeleteMatching(func(name string) bool {
		return flowstate.ClassifyFactFamily(name) == family
	})
}

func (v *SmallStateView) InvalidateFactPrefix(prefix string) {
	v.DeleteMatching(func(name string) bool { return strings.HasPrefix(name, prefix) })
}

func (v *SmallStateView) ClearMutableFacts() {
	v.Clear()
}

func (v *SmallStateView) CloneAbstractState() flowstate.State {
	copy := *v
	return &copy
}

func (v *SmallStateView) JoinAbstractState(other flowstate.State) flowstate.State {
	right, ok := other.(*SmallStateView)
	if !ok || right.Arena != v.Arena {
		panic("joining different small-state arenas")
	}
	if right.NamePolicy.Revision() != v.NamePolicy.Revision() {
		panic("joining different name policies")
	}
	out := &SmallStateView{
		SmallStateStorage: v.SmallStateStorage.Join(right.SmallStateStorage),
		Authority:         sameSummaryAuthority(v.Authority, right.Authority),
		NamePolicy:        v.NamePolicy,
	}
	for _, fact := range v.Facts() {
		if _, found := right.Find(fact.ID); found {
			continue
		}
		name := v.Arena.Interner.Name(fact.ID)
		if alias, ok := flowstate.MatchingWriteAlias(right, name, fact.Value); ok {
			out.Set(name, flowvalue.JoinValue(fact.Value, alias))
		}
	}
	return out
}

func (v *SmallStateView) WidenAbstractState(other flowstate.State) flowstate.State {
	right, ok := other.(*SmallStateView)
	if !ok || right.Arena != v.Arena {
		panic("widening different small-state arenas")
	}
	if right.NamePolicy.Revision() != v.NamePolicy.Revision() {
		panic("widening different name policies")
	}
	out := &SmallStateView{
		SmallStateStorage: v.SmallStateStorage.Widen(right.SmallStateStorage),
		NamePolicy:        right.NamePolicy,
	}
	out.Authority = sameSummaryAuthority(v.Authority, right.Authority)
	return out
}

func (v *SmallStateView) EqualAbstractState(other flowstate.State) bool {
	right, ok := other.(*SmallStateView)
	if !ok || right.Authority != v.Authority || right.NamePolicy.Revision() != v.NamePolicy.Revision() {
		return false
	}
	return v.SmallStateStorage.Equal(right.SmallStateStorage)
}

func (v *SmallStateView) MaterializeAbstractState() flowvalue.Env {
	return v.SmallStateStorage.Materialize()
}

var _ flowstate.State = (*SmallStateView)(nil)
