package eval

import (
	model "github.com/prepaser/eracheck/internal/model"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func evalCertifiedBranchReturn(call abstractCallIR, state Context, name string) (flowvalue.Value, bool) {
	if state.Reader == nil {
		return flowvalue.Value{}, false
	}
	plan, ok := flowcall.LookupBranchReturnAuthority(state.Reader, name)
	if !ok || plan == nil {
		return flowvalue.Value{}, false
	}
	flowValue, ok := evaluateBranchReturnCall(plan, call, state)
	if !ok {
		return flowvalue.Value{}, false
	}
	flowValue = flowvalue.WithAbstractDependency(flowValue, flowvalue.AbstractCallProof, flowvalue.BranchFunctionDependencyPrefix+name)
	bundle, ok := (flowcertificate.KernelProofFacts{State: state.Reader}).LookupSummary(name)
	if !ok {
		return flowvalue.Value{}, false
	}
	actuals := make([]pkvalue.Value, len(call.args))
	for index := range call.args {
		if index == plan.RefIndex {
			actuals[index] = pkvalue.Unknown()
			continue
		}
		value := call.ArgumentState(index, state)
		if !value.IsConstant() || value.Kind != flowvalue.IntervalValue {
			return flowvalue.Value{}, false
		}
		flowValue.Dependencies = flowvalue.MergeDependencies(flowValue.Dependencies, value.Dependencies)
		actuals[index] = flowcertificate.KernelProofValue(value)
	}
	refs, ok := branchReturnActualFacts(call, state, plan, bundle, actuals)
	if !ok {
		return flowvalue.Value{}, false
	}
	value, ok := bundle.BranchReturnWithRefs(actuals, refs)
	if !ok {
		return flowvalue.Value{}, false
	}
	verified := flowcertificate.AbstractValueFromKernel(value)
	if !flowvalue.SameProofValue(flowValue, verified) {
		return flowvalue.Value{}, false
	}
	return flowValue, true
}

// The kernel selects its own REF leaf; flow's path is evaluated independently.
func branchReturnActualFacts(call abstractCallIR, state Context, plan *flowcall.BranchPlan, bundle pksummary.SummaryCallCapability, actuals []pkvalue.Value) (map[int]map[string]pkvalue.Value, bool) {
	if plan == nil || plan.RefIndex < 0 {
		return nil, true
	}
	if call.arena == nil || plan.RefIndex >= len(call.args) || state.Reader == nil {
		return nil, false
	}
	parameter, suffix, ok := bundle.SelectedBranchRef(actuals)
	if !ok {
		return nil, false
	}
	if parameter < 0 {
		return nil, true
	}
	if parameter != plan.RefIndex {
		return nil, false
	}
	id := call.args[parameter]
	if !call.arena.Contains(id) {
		return nil, false
	}
	node := call.arena.NodeAt(id)
	if node.Kind != model.ExprName && (node.Kind != model.ExprArray || node.Count != 0) {
		return nil, false
	}
	name := flowir.StateName(state.Policy(), pkpolicy.NameVariables, call.arena.SymbolValue(node.Symbol()))
	if name == "" {
		return nil, false
	}
	value, found := state.Reader.LookupFact(flowstate.NewFactKey(flowvalue.AbstractArrayPrefix + name + suffix))
	if !found || !value.IsConstant() || value.Kind != flowvalue.IntervalValue {
		return nil, false
	}
	return map[int]map[string]pkvalue.Value{parameter: {suffix: flowcertificate.KernelProofValue(value)}}, true
}
