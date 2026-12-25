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
	Authority *flowcall.Lookup `json:"-"`
}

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
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	return SmallStateView{SmallStateStorage: flowstate.NewSmallStateStorage(initial, policy)}
}

func NewSmallStateWithAuthority(initial flowvalue.Env, authority *flowcall.Lookup, policy pkpolicy.NamePolicy) SmallStateView {
	state := newSmallState(initial, policy)
	state.Authority = authority
	return state
}

func (v *SmallStateView) InvalidateFactFamily(family flowstate.FactFamily) {
	v.DeleteMatching(func(name string) bool {
		return flowstate.ClassifyFactFamily(name) == family
	})
}

func (v *SmallStateView) InvalidateFactPrefix(prefix string) {
	v.DeleteMatching(func(name string) bool { return strings.HasPrefix(name, prefix) })
}

func (v *SmallStateView) CloneAbstractState() flowstate.State {
	copy := *v
	return &copy
}

func (v *SmallStateView) JoinAbstractState(other flowstate.State) flowstate.State {
	right, ok := other.(*SmallStateView)
	if !ok {
		panic("joining different state backends")
	}
	if right.NamePolicy.Revision() != v.NamePolicy.Revision() {
		panic("joining different name policies")
	}
	return &SmallStateView{
		SmallStateStorage: v.SmallStateStorage.Join(&right.SmallStateStorage),
		Authority:         sameSummaryAuthority(v.Authority, right.Authority),
	}
}

func (v *SmallStateView) WidenAbstractState(other flowstate.State) flowstate.State {
	right, ok := other.(*SmallStateView)
	if !ok {
		panic("widening different state backends")
	}
	if right.NamePolicy.Revision() != v.NamePolicy.Revision() {
		panic("widening different name policies")
	}
	return &SmallStateView{
		SmallStateStorage: v.SmallStateStorage.Widen(right.SmallStateStorage, nil),
		Authority:         sameSummaryAuthority(v.Authority, right.Authority),
	}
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
