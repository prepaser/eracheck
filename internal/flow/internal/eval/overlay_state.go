package eval

import (
	model "github.com/prepaser/eracheck/internal/model"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"strings"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

type OverlayStateView struct {
	flowstate.OverlayStateStorage
	Authority  *flowcall.Lookup    `json:"-"`
	NamePolicy pkpolicy.NamePolicy `json:"-"`
}

func (v OverlayStateView) IdentifierPolicy() pkpolicy.NamePolicy { return v.NamePolicy }

func (v OverlayStateView) LookupSummary(name string) (pksummary.SummaryCallCapability, bool) {
	return v.Authority.LookupSummary(name)
}

func (v OverlayStateView) LookupSummaryEntry(name string) (pksummary.SummaryCallCapability, bool) {
	return v.Authority.LookupSummaryEntry(name)
}

func (v OverlayStateView) LookupBranchReturn(name string) (*flowcall.BranchPlan, bool) {
	return v.Authority.LookupBranchReturn(name)
}

func (v OverlayStateView) LookupExistCSV() (proofsource.ExistCSVCapability, bool) {
	return v.Authority.LookupExistCSV()
}

func newOverlayState(values flowvalue.Env, policies ...pkpolicy.NamePolicy) OverlayStateView {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	base, immutable := flowvalue.Env{}, flowvalue.Env{}
	for name, value := range values {
		if flowvalue.ImmutableAbstractName(name) {
			immutable[name] = value
		} else {
			base[name] = value
		}
	}
	return OverlayStateView{
		OverlayStateStorage: flowstate.OverlayStateStorage{Base: base, Immutable: immutable, Layer: &flowstate.OverlayLayer{}},
		NamePolicy:          policy,
	}
}

func NewOverlayStateWithAuthority(values flowvalue.Env, authority *flowcall.Lookup, policy pkpolicy.NamePolicy) OverlayStateView {
	state := newOverlayState(values, policy)
	state.Authority = authority
	return state
}

func (v OverlayStateView) LookupFact(key flowstate.FactKey) (flowvalue.Value, bool) {
	name := flowvalue.StateFactName(v.NamePolicy, key.Name)
	if value, ok := v.LookupMutable(name); ok {
		return value, true
	}
	return flowvalue.AbstractLookup(v.Immutable, name)
}

func (v OverlayStateView) LookupMutable(name string) (flowvalue.Value, bool) {
	return v.Lookup(name)
}

func (v OverlayStateView) RangeFacts(yield func(flowstate.FactKey, flowvalue.Value) bool) {
	if !v.RangeMutable(yield) {
		return
	}
	for name, value := range v.Immutable {
		if _, shadowed := v.LookupMutable(name); shadowed {
			continue
		}
		if !yield(flowstate.NewFactKey(name), value) {
			return
		}
	}
}

func (v OverlayStateView) RangeMutable(yield func(flowstate.FactKey, flowvalue.Value) bool) bool {
	return v.OverlayStateStorage.RangeFacts(yield)
}

func (v OverlayStateView) SetFact(key flowstate.FactKey, value flowvalue.Value) {
	if flowvalue.ImmutableAbstractName(key.Name) {
		return
	}
	name := flowvalue.StateFactName(v.NamePolicy, key.Name)
	if name == "" && key.Name != "" {
		return
	}
	v.SetOverlayFact(name, value)
}

func (v OverlayStateView) SetOverlayFact(name string, value flowvalue.Value) {
	v.Set(name, value)
}

func (v OverlayStateView) DeleteFact(key flowstate.FactKey) {
	if flowvalue.ImmutableAbstractName(key.Name) {
		return
	}
	name := flowvalue.StateFactName(v.NamePolicy, key.Name)
	v.Delete(name)
}

func (v OverlayStateView) InvalidateFactFamily(family flowstate.FactFamily) {
	v.DeleteMatching(func(name string) bool {
		return flowstate.ClassifyFactFamily(name) == family
	})
}

func (v OverlayStateView) InvalidateFactPrefix(prefix string) {
	v.DeleteMatching(func(name string) bool {
		return strings.HasPrefix(name, prefix)
	})
}

func (v OverlayStateView) ClearMutableFacts() {
	v.DeleteMatching(func(string) bool { return true })
}

func (v OverlayStateView) DeleteMatching(matches func(string) bool) {
	v.RangeMutable(func(key flowstate.FactKey, _ flowvalue.Value) bool {
		if matches(key.Name) {
			v.DeleteFact(key)
		}
		return true
	})
}

func (v OverlayStateView) CloneAbstractState() flowstate.State {
	return OverlayStateView{
		OverlayStateStorage: v.OverlayStateStorage.Clone(),
		Authority:           v.Authority,
		NamePolicy:          v.NamePolicy,
	}
}

func (v OverlayStateView) JoinAbstractState(other flowstate.State) flowstate.State {
	right, ok := other.(OverlayStateView)
	if !ok {
		panic("joining different abstract state backends")
	}
	if right.NamePolicy.Revision() != v.NamePolicy.Revision() {
		panic("joining different name policies")
	}
	out := v.CloneAbstractState().(OverlayStateView)
	out.Authority = sameSummaryAuthority(v.Authority, right.Authority)
	v.RangeMutable(func(key flowstate.FactKey, left flowvalue.Value) bool {
		rightValue, exists := right.LookupMutable(key.Name)
		if !exists {
			rightValue, exists = flowstate.MatchingWriteAlias(right, key.Name, left)
		}
		if !exists {
			out.DeleteFact(key)
			return true
		}
		joined := flowvalue.JoinValue(left, rightValue)
		if joined.Tracked() {
			if joined != left {
				out.SetFact(key, joined)
			}
		} else {
			out.DeleteFact(key)
		}
		return true
	})
	for name, left := range v.Immutable {
		rightValue, exists := right.LookupFact(flowstate.NewFactKey(name))
		if !exists {
			continue
		}
		if joined := flowvalue.JoinValue(left, rightValue); joined.Tracked() && joined != left {
			out.SetOverlayFact(name, joined)
		}
	}
	return out
}

func (v OverlayStateView) WidenAbstractState(next flowstate.State) flowstate.State {
	right, ok := next.(OverlayStateView)
	if !ok {
		panic("widening different abstract state backends")
	}
	if right.NamePolicy.Revision() != v.NamePolicy.Revision() {
		panic("widening different name policies")
	}
	out := right.CloneAbstractState().(OverlayStateView)
	out.Authority = sameSummaryAuthority(v.Authority, right.Authority)
	right.RangeMutable(func(key flowstate.FactKey, value flowvalue.Value) bool {
		if previous, exists := v.LookupFact(key); exists {
			if widened := flowvalue.WidenAbstractValue(previous, value); widened != value {
				if flowvalue.ImmutableAbstractName(key.Name) {
					out.SetOverlayFact(key.Name, widened)
				} else {
					out.SetFact(key, widened)
				}
			}
		}
		return true
	})
	return out
}

func (v OverlayStateView) EqualAbstractState(other flowstate.State) bool {
	right, ok := other.(OverlayStateView)
	if !ok || right.Authority != v.Authority || right.NamePolicy.Revision() != v.NamePolicy.Revision() {
		return false
	}
	equal := true
	v.RangeMutable(func(key flowstate.FactKey, value flowvalue.Value) bool {
		current, exists := right.LookupFact(key)
		equal = exists && current == value
		return equal
	})
	if !equal {
		return false
	}
	right.RangeMutable(func(key flowstate.FactKey, value flowvalue.Value) bool {
		current, exists := v.LookupFact(key)
		equal = exists && current == value
		return equal
	})
	return equal
}

func (v OverlayStateView) MaterializeAbstractState() flowvalue.Env {
	out := make(flowvalue.Env, len(v.Immutable)+len(v.Base))
	for name, value := range v.Immutable {
		out[name] = value
	}
	v.RangeMutable(func(key flowstate.FactKey, value flowvalue.Value) bool {
		out[key.Name] = value
		return true
	})
	return out
}

var (
	_ flowstate.Editor = OverlayStateView{}
)
var (
	_ flowstate.State = OverlayStateView{}
)

func RefineAbstractStateCondition(
	arena *flowir.Arena,
	id model.ExprID,
	truth bool,
	state flowstate.State,
) (flowstate.State, bool) {
	if arena == nil || !arena.Contains(id) {
		return state, true
	}
	node := arena.NodeAt(id)
	op := arena.SymbolValue(node.Symbol())
	if node.Kind == model.ExprUnary && op == "!" {
		return RefineAbstractStateCondition(arena, node.Left, !truth, state)
	}
	if node.Kind != model.ExprBinary {
		if node.Kind == model.ExprName {
			value := EvalAbstractStateID(arena, id, Context{Reader: state})
			if value.IsConstant() {
				return state, (value.Min != 0) == truth
			}
		}
		return state, true
	}
	if AbstractEvaluationOrderRisk(arena, id, state) {
		return state, true
	}
	if next, handled, ok := refineAbstractLogicalCondition(arena, node, op, truth, state); handled {
		return next, ok
	}
	name, operator, limit, ok := FactComparisonConstraint(arena, node, state)
	if !ok {
		return state, true
	}
	value, ok := state.LookupFact(flowstate.NewFactKey(name))
	if !ok || !value.Known() {
		if !flowvalue.ImmutableAbstractName(name) && (!ok || !value.Tracked()) && (operator == "==" && truth || operator == "!=" && !truth) && limit.IsConstant() {
			state.SetFact(flowstate.NewFactKey(name), flowvalue.WithAbstractDependency(limit, flowvalue.AbstractRangeProof, name))
		}
		return state, true
	}
	refined, feasible := RefinedComparisonValue(value, operator, limit, truth)
	if !feasible {
		return nil, false
	}
	if refined != value {
		state.SetFact(flowstate.NewFactKey(name), flowvalue.WithAbstractDependency(
			refined, flowvalue.AbstractRangeProof, name,
		))
	}
	return state, true
}

func refineAbstractLogicalCondition(arena *flowir.Arena, node model.ExprNode, op string, truth bool, state flowstate.State) (flowstate.State, bool, bool) {
	if op != "&&" || !truth {
		if op != "||" || truth {
			return nil, false, false
		}
	}
	next, ok := RefineAbstractStateCondition(arena, node.Left, truth, state)
	if !ok {
		return nil, true, false
	}
	next, ok = RefineAbstractStateCondition(arena, node.Right, truth, next)
	return next, true, ok
}
