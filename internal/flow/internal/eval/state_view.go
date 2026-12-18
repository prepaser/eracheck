package eval

import (
	application "github.com/prepaser/eracheck/internal/proofkernel/summary/application"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	"strings"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

type RecordingStateReader struct {
	Source flowstate.Reader       `json:"-"`
	Facts  []application.FormFact `json:"-"`
}

func (r *RecordingStateReader) LookupSummary(name string) (pksummary.SummaryCallCapability, bool) {
	return flowcall.LookupSummaryAuthority(r.Source, name)
}

func (r *RecordingStateReader) LookupSummaryEntry(name string) (pksummary.SummaryCallCapability, bool) {
	return flowcall.LookupSummaryAuthorityEntry(r.Source, name)
}

func (r *RecordingStateReader) SyntaxPolicy() (pkpolicy.SyntaxPolicy, bool) {
	if source, ok := r.Source.(flowcertificate.SyntaxPolicyReader); ok {
		return source.SyntaxPolicy()
	}
	return pkpolicy.SyntaxPolicy{}, false
}

func (r *RecordingStateReader) LookupBranchReturn(name string) (*flowcall.BranchPlan, bool) {
	return flowcall.LookupBranchReturnAuthority(r.Source, name)
}

func (r *RecordingStateReader) LookupExistCSV() (proofsource.ExistCSVCapability, bool) {
	return flowcertificate.LookupExistCSVAuthority(r.Source)
}

func (r *RecordingStateReader) LookupFact(key flowstate.FactKey) (flowvalue.Value, bool) {
	value, ok := flowstate.LookupAbstractWriteFact(r.Source, key.Name)
	r.Record(key, value, ok)
	return value, ok
}

func (r *RecordingStateReader) RangeFacts(yield func(flowstate.FactKey, flowvalue.Value) bool) {
	r.Source.RangeFacts(func(key flowstate.FactKey, value flowvalue.Value) bool {
		r.Record(key, value, true)
		return yield(key, value)
	})
}

func (r *RecordingStateReader) Proof(source, target string, commands ...string) *application.FormTargetProof {
	namespace := pkpolicy.NameFunctions
	if len(commands) != 0 {
		namespace = application.FormTargetNamespace(commands[0])
	}
	return application.NewFormTargetProofIn(namespace, source, target, r.Facts, flowstate.ReaderIdentifierPolicy(r.Source))
}

func (r *RecordingStateReader) Record(key flowstate.FactKey, value flowvalue.Value, present bool) {
	if key.Name == "$CONTEXT:NO_IMPLICIT_TARGET" || strings.HasPrefix(key.Name, flowvalue.AbstractUserFunctionPrefix) || strings.HasPrefix(key.Name, flowvalue.AbstractCharacterArrayMetadataPrefix) {
		return
	}
	for i := range r.Facts {
		if r.Facts[i].Name == key.Name {
			return
		}
	}
	r.Facts = append(r.Facts, application.FormFact{
		Name: key.Name, Value: flowcertificate.KernelProofValue(value),
		Auth: flowcertificate.ProofFactAuthentication(value), Present: present,
	})
}

var (
	_ flowstate.Editor = MapStateView{}
)
var (
	_ flowstate.Editor = FactStateView{}
)
var (
	_ flowstate.State = MapStateView{}
)
var (
	_ flowstate.State = FactStateView{}
)

type MapStateView struct {
	Values     flowvalue.Env       `json:"-"`
	Authority  *flowcall.Lookup    `json:"-"`
	NamePolicy pkpolicy.NamePolicy `json:"-"`
}

func (v MapStateView) IdentifierPolicy() pkpolicy.NamePolicy { return v.NamePolicy }

func (v MapStateView) SyntaxPolicy() (pkpolicy.SyntaxPolicy, bool) {
	return v.Authority.SyntaxPolicy()
}

func sameSummaryAuthority(left, right *flowcall.Lookup) *flowcall.Lookup {
	if left == right {
		return left
	}
	return nil
}

func (v MapStateView) LookupSummary(name string) (pksummary.SummaryCallCapability, bool) {
	return v.Authority.LookupSummary(name)
}

func (v MapStateView) LookupSummaryEntry(name string) (pksummary.SummaryCallCapability, bool) {
	return v.Authority.LookupSummaryEntry(name)
}

func (v MapStateView) LookupBranchReturn(name string) (*flowcall.BranchPlan, bool) {
	return v.Authority.LookupBranchReturn(name)
}

func (v MapStateView) LookupExistCSV() (proofsource.ExistCSVCapability, bool) {
	return v.Authority.LookupExistCSV()
}

func (v MapStateView) LookupFact(key flowstate.FactKey) (flowvalue.Value, bool) {
	return flowvalue.AbstractLookup(v.Values, flowvalue.StateFactName(v.NamePolicy, key.Name))
}

func (v MapStateView) RangeFacts(yield func(flowstate.FactKey, flowvalue.Value) bool) {
	for name, value := range v.Values {
		if !yield(flowstate.NewFactKey(flowvalue.StateFactName(v.NamePolicy, name)), value) {
			return
		}
	}
}

func (v MapStateView) SetFact(key flowstate.FactKey, value flowvalue.Value) {
	name := flowvalue.StateFactName(v.NamePolicy, key.Name)
	if name == "" && key.Name != "" || flowvalue.ImmutableAbstractName(name) {
		return
	}
	v.Values[name] = value
}

func (v MapStateView) DeleteFact(key flowstate.FactKey) {
	name := flowvalue.StateFactName(v.NamePolicy, key.Name)
	if flowvalue.ImmutableAbstractName(name) {
		return
	}
	delete(v.Values, name)
}

func (v MapStateView) InvalidateFactFamily(family flowstate.FactFamily) {
	for name := range v.Values {
		if flowstate.ClassifyFactFamily(name) == family && !flowvalue.ImmutableAbstractName(name) {
			delete(v.Values, name)
		}
	}
}

func (v MapStateView) InvalidateFactPrefix(prefix string) {
	for name := range v.Values {
		if strings.HasPrefix(name, prefix) && !flowvalue.ImmutableAbstractName(name) {
			delete(v.Values, name)
		}
	}
}

func (v MapStateView) ClearMutableFacts() {
	for name := range v.Values {
		if !flowvalue.ImmutableAbstractName(name) {
			delete(v.Values, name)
		}
	}
}

func (v MapStateView) CloneAbstractState() flowstate.State {
	return MapStateView{Values: flowvalue.CloneEnv(v.Values), Authority: v.Authority, NamePolicy: v.NamePolicy}
}

func (v MapStateView) JoinAbstractState(other flowstate.State) flowstate.State {
	right, ok := other.(MapStateView)
	if !ok {
		panic("joining different abstract state backends")
	}
	return MapStateView{Values: flowvalue.JoinEnv(v.Values, right.Values), Authority: sameSummaryAuthority(v.Authority, right.Authority), NamePolicy: v.NamePolicy}
}

func (v MapStateView) WidenAbstractState(next flowstate.State) flowstate.State {
	right, ok := next.(MapStateView)
	if !ok {
		panic("widening different abstract state backends")
	}
	return MapStateView{Values: flowvalue.WidenEnv(v.Values, flowvalue.CloneEnv(right.Values)), Authority: sameSummaryAuthority(v.Authority, right.Authority), NamePolicy: v.NamePolicy}
}

func (v MapStateView) EqualAbstractState(other flowstate.State) bool {
	right, ok := other.(MapStateView)
	return ok && v.Authority == right.Authority && v.NamePolicy.Revision() == right.NamePolicy.Revision() && flowvalue.EqualEnv(v.Values, right.Values)
}

func (v MapStateView) MaterializeAbstractState() flowvalue.Env {
	return v.Values
}

type FactStateView struct {
	State      *flowstate.FactState    `json:"-"`
	Interner   *flowstate.FactInterner `json:"-"`
	Authority  *flowcall.Lookup        `json:"-"`
	NamePolicy pkpolicy.NamePolicy     `json:"-"`
}

func (v FactStateView) IdentifierPolicy() pkpolicy.NamePolicy { return v.NamePolicy }

func (v FactStateView) SyntaxPolicy() (pkpolicy.SyntaxPolicy, bool) {
	return v.Authority.SyntaxPolicy()
}

func (v FactStateView) LookupSummary(name string) (pksummary.SummaryCallCapability, bool) {
	return v.Authority.LookupSummary(name)
}

func (v FactStateView) LookupSummaryEntry(name string) (pksummary.SummaryCallCapability, bool) {
	return v.Authority.LookupSummaryEntry(name)
}

func (v FactStateView) LookupBranchReturn(name string) (*flowcall.BranchPlan, bool) {
	return v.Authority.LookupBranchReturn(name)
}

func (v FactStateView) LookupExistCSV() (proofsource.ExistCSVCapability, bool) {
	return v.Authority.LookupExistCSV()
}

func (v FactStateView) LookupFact(key flowstate.FactKey) (flowvalue.Value, bool) {
	name := flowvalue.StateFactName(v.NamePolicy, key.Name)
	if id, ok := v.Interner.Ids[name]; ok {
		if value, found := v.State.Get(id); found {
			return value, true
		}
	}
	if value, found := flowvalue.AbstractLookup(v.Interner.Immutable, name); found {
		return value, true
	}
	if id, ok := v.Interner.Ids[flowvalue.AbstractFactsKey]; ok {
		if holder, found := v.State.Get(id); found && holder.Metadata != nil {
			return flowvalue.AbstractMetadataLookup(holder.Metadata, name)
		}
	}
	return flowvalue.Value{}, false
}

func (v FactStateView) RangeQualifiedFacts(yield func(flowstate.FactKey, flowvalue.Value) bool) {
	v.State.RangeQualified(v.Interner, yield)
}

func (v FactStateView) RangeFacts(yield func(flowstate.FactKey, flowvalue.Value) bool) {
	snapshot := *v.State
	more := true
	snapshot.Range(func(id flowstate.FactID, value flowvalue.Value) bool {
		name := v.Interner.Name(id)
		more = yield(flowstate.NewFactKey(flowvalue.StateFactName(v.NamePolicy, name)), value)
		return more
	})
	if !more {
		return
	}
	for name, value := range v.Interner.Immutable {
		if id, exists := v.Interner.Ids[name]; exists {
			if _, shadowed := snapshot.Get(id); shadowed {
				continue
			}
		}
		if !yield(flowstate.NewFactKey(flowvalue.StateFactName(v.NamePolicy, name)), value) {
			return
		}
	}
}

func (v FactStateView) SetFact(key flowstate.FactKey, value flowvalue.Value) {
	name := flowvalue.StateFactName(v.NamePolicy, key.Name)
	if name == "" && key.Name != "" || flowvalue.ImmutableAbstractName(name) {
		return
	}
	v.State.Set(v.Interner.Intern(name), value)
}

func (v FactStateView) DeleteFact(key flowstate.FactKey) {
	name := flowvalue.StateFactName(v.NamePolicy, key.Name)
	if flowvalue.ImmutableAbstractName(name) {
		return
	}
	if id, ok := v.Interner.Ids[name]; ok {
		v.State.Delete(id)
	}
}

func (v FactStateView) InvalidateFactFamily(family flowstate.FactFamily) {
	v.State.Invalidate(v.Interner, family)
}

func (v FactStateView) InvalidateFactPrefix(prefix string) {
	if array, ok := strings.CutPrefix(prefix, flowvalue.AbstractArrayPrefix); ok {
		if base, exact := strings.CutSuffix(array, ":"); exact && !strings.Contains(base, ":") {
			v.State.InvalidateArray(v.Interner, base)
			return
		}
	}
	v.State.Range(func(id flowstate.FactID, _ flowvalue.Value) bool {
		name := v.Interner.Name(id)
		if strings.HasPrefix(name, prefix) && !flowvalue.ImmutableAbstractName(name) {
			v.State.Delete(id)
		}
		return true
	})
}

func (v FactStateView) ClearMutableFacts() {
	v.State.Range(func(id flowstate.FactID, _ flowvalue.Value) bool {
		if !flowvalue.ImmutableAbstractName(v.Interner.Name(id)) {
			v.State.Delete(id)
		}
		return true
	})
}

func (v FactStateView) CloneAbstractState() flowstate.State {
	state := v.State.Clone()
	return FactStateView{State: &state, Interner: v.Interner, Authority: v.Authority, NamePolicy: v.NamePolicy}
}

func JoinFactViews(interner *flowstate.FactInterner, left, right flowstate.FactState) flowstate.FactState {
	out := flowstate.JoinFactStates(interner, left, right)
	view := FactStateView{State: &right, Interner: interner, NamePolicy: interner.NamePolicy}
	left.RangeChanges(right, func(id flowstate.FactID, value flowvalue.Value) bool {
		if _, found := right.Get(id); !found {
			if alias, ok := flowstate.MatchingWriteAlias(view, interner.Name(id), value); ok {
				out.Set(id, flowvalue.JoinValue(value, alias))
			}
		}
		return true
	})
	return out
}

func (v FactStateView) JoinAbstractState(other flowstate.State) flowstate.State {
	right, ok := other.(FactStateView)
	if !ok || right.Interner != v.Interner {
		panic("joining different abstract state backends")
	}
	state := JoinFactViews(v.Interner, *v.State, *right.State)
	return FactStateView{State: &state, Interner: v.Interner, Authority: sameSummaryAuthority(v.Authority, right.Authority), NamePolicy: v.NamePolicy}
}

func (v FactStateView) WidenAbstractState(next flowstate.State) flowstate.State {
	right, ok := next.(FactStateView)
	if !ok || right.Interner != v.Interner {
		panic("widening different abstract state backends")
	}
	state := flowstate.WidenFactState(v.Interner, *v.State, *right.State)
	return FactStateView{State: &state, Interner: v.Interner, Authority: sameSummaryAuthority(v.Authority, right.Authority), NamePolicy: v.NamePolicy}
}

func (v FactStateView) EqualAbstractState(other flowstate.State) bool {
	right, ok := other.(FactStateView)
	return ok && right.Authority == v.Authority && right.Interner == v.Interner && right.NamePolicy.Revision() == v.NamePolicy.Revision() &&
		flowstate.EqualFactStates(*v.State, *right.State)
}

func (v FactStateView) MaterializeAbstractState() flowvalue.Env {
	return v.State.Materialize(v.Interner)
}
