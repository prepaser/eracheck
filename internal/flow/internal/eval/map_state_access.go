package eval

import (
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

type MapStateAccess flowvalue.Env

func (s MapStateAccess) IdentifierPolicy() pkpolicy.NamePolicy { return pkpolicy.NamePolicy{} }

func MapTransferAccess(values flowvalue.Env, policy pkpolicy.NamePolicy, authorities ...*flowcall.Lookup) flowstate.Editor {
	var authority *flowcall.Lookup
	if len(authorities) != 0 {
		authority = authorities[0]
	}
	if authority == nil && !policy.Configured && policy.ForSourceNamesSupported() {
		return MapStateAccess(values)
	}
	return MapStateView{Values: values, Authority: authority, NamePolicy: policy}
}

func (s MapStateAccess) LookupExistCSV() (proofsource.ExistCSVCapability, bool) {
	return proofsource.ExistCSVCapability{}, false
}

func (s MapStateAccess) LookupFact(k flowstate.FactKey) (flowvalue.Value, bool) {
	return flowvalue.AbstractLookup(flowvalue.Env(s), k.Name)
}

func (s MapStateAccess) RangeFacts(yield func(flowstate.FactKey, flowvalue.Value) bool) {
	MapStateView{Values: flowvalue.Env(s)}.RangeFacts(yield)
}

func (s MapStateAccess) SetFact(k flowstate.FactKey, v flowvalue.Value) {
	if flowvalue.ImmutableAbstractName(k.Name) {
		return
	}
	s[k.Name] = v
}

func (s MapStateAccess) DeleteFact(k flowstate.FactKey) {
	if flowvalue.ImmutableAbstractName(k.Name) {
		return
	}
	delete(s, k.Name)
}

func (s MapStateAccess) InvalidateFactFamily(f flowstate.FactFamily) {
	MapStateView{Values: flowvalue.Env(s)}.InvalidateFactFamily(f)
}

func (s MapStateAccess) InvalidateFactPrefix(prefix string) {
	MapStateView{Values: flowvalue.Env(s)}.InvalidateFactPrefix(prefix)
}

func (s MapStateAccess) ClearMutableFacts() {
	MapStateView{Values: flowvalue.Env(s)}.ClearMutableFacts()
}
