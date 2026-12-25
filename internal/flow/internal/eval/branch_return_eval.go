package eval

import (
	model "github.com/prepaser/eracheck/internal/model"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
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
	flowValue, actuals, ok := evaluateBranchReturnCall(plan, call, state)
	if !ok {
		return flowvalue.Value{}, false
	}
	flowValue = flowvalue.WithAbstractDependency(flowValue, flowvalue.AbstractCallProof, flowvalue.BranchFunctionDependencyPrefix+name)
	bundle, ok := (flowcertificate.KernelProofFacts{State: state.Reader}).LookupSummary(name)
	if !ok {
		return flowvalue.Value{}, false
	}
	value, ok := bundle.BranchReturn(actuals, func(parameter int, suffix string) (pkvalue.Value, bool) {
		if parameter != plan.RefIndex {
			return pkvalue.Unknown(), false
		}
		return branchReturnActualFact(call, state, parameter, suffix)
	})
	if !ok {
		return flowvalue.Value{}, false
	}
	verified := flowcertificate.AbstractValueFromKernel(value)
	if !flowvalue.SameProofValue(flowValue, verified) {
		return flowvalue.Value{}, false
	}
	return flowValue, true
}

func branchReturnActualFact(call abstractCallIR, state Context, parameter int, suffix string) (pkvalue.Value, bool) {
	id := call.args[parameter]
	if !call.arena.Contains(id) {
		return pkvalue.Unknown(), false
	}
	node := call.arena.NodeAt(id)
	if node.Kind != model.ExprName && (node.Kind != model.ExprArray || node.Count != 0) {
		return pkvalue.Unknown(), false
	}
	name := flowir.StateName(state.Policy(), pkpolicy.NameVariables, call.arena.SymbolValue(node.Symbol()))
	if name == "" {
		return pkvalue.Unknown(), false
	}
	value, found := state.Reader.LookupFact(flowstate.NewFactKey(flowvalue.AbstractArrayPrefix + name + suffix))
	if !found || !value.IsConstant() || value.Kind != flowvalue.IntervalValue {
		return pkvalue.Unknown(), false
	}
	return flowcertificate.KernelProofValue(value), true
}
