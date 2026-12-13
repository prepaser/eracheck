package eval

import (
	contracts "github.com/prepaser/eracheck/internal/contracts"
	model "github.com/prepaser/eracheck/internal/model"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"strings"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func evalAbstractCallSummary(
	call abstractCallIR,
	state Context,
	name string,
	summary flowvalue.Value,
) (flowvalue.Value, bool) {
	params := strings.Split(summary.Dependencies, "\x1f")
	metadata, ok := state.Reader.LookupFact(flowstate.NewFactKey(flowvalue.SummaryMetadataPrefix + name))
	total, optional, defaults := len(params), []bool(nil), []string(nil)
	if ok && metadata.Kind == flowvalue.StringValue {
		total, optional, defaults, ok = flowcall.DecodeSummaryCallMetadata(metadata.Text)
		if total == 0 && summary.Dependencies == "" {
			params = nil
		}
	} else {
		ok = len(call.args) == total
	}
	if !ok || len(params) != total || len(call.args) > total || !summaryCallArityFromMetadata(len(call.args), total, optional, defaults) {
		return flowvalue.Value{}, false
	}
	bindings, valid := abstractCallBindings(call, state, params, defaults)
	x := summary.Expression
	if !valid || x.ID == 0 {
		return flowvalue.Value{}, false
	}
	next := abstractCallSummaryState(state, bindings)
	return flowvalue.WithAbstractDependency(
		EvalAbstractStateID(x.Arena, x.ID, next), flowvalue.AbstractCallProof, flowvalue.AbstractFunctionPrefix+name,
	), true
}

func summaryCallArityFromMetadata(provided, total int, optional []bool, defaults []string) bool {
	if provided > total {
		return false
	}
	for index := provided; index < total; index++ {
		if index >= len(optional) || !optional[index] || index >= len(defaults) || defaults[index] == "" {
			return false
		}
		if _, ok := flowcertificate.SummaryDefaultValue(defaults[index]); !ok {
			return false
		}
	}
	return true
}

func abstractCallBindings(
	call abstractCallIR,
	state Context,
	params []string,
	defaults []string,
) (map[string]flowvalue.Value, bool) {
	bindings := make(map[string]flowvalue.Value, len(params))
	authority, _ := (flowcertificate.KernelProofFacts{State: state.Reader}).LookupSummary(call.name)
	policy := state.Policy()
	for i, param := range params {
		if param == "" {
			continue
		}
		var value flowvalue.Value
		if i < len(call.args) {
			if authority.ReadOnlyRefParameter(i) {
				if !bindSummaryWholeArray(call, state, i, param, bindings) {
					return nil, false
				}
				continue
			}
			value = call.ArgumentState(i, state)
			if !value.Tracked() {
				return nil, false
			}
		} else {
			defaultValue, ok := flowcertificate.SummaryDefaultValue(defaults[i])
			if !ok {
				return nil, false
			}
			value = defaultValue
		}
		param = flowir.StateName(policy, pkpolicy.NameVariables, param)
		bindings[param] = value
		if strings.Contains(param, ":") {
			bindings["$ARRAY:"+param] = value
			if base, ok := strings.CutSuffix(param, ":0"); ok && !strings.Contains(base, ":") {
				bindings[base] = value
			}
		}
	}
	return bindings, true
}

// bindSummaryWholeArray maps facts for a concrete whole-array actual onto the
// callee's formal array namespace. A whole-array argument itself has no scalar
// abstract value; its element facts are the only sound binding.
func bindSummaryWholeArray(
	call abstractCallIR,
	state Context,
	index int,
	formal string,
	bindings map[string]flowvalue.Value,
) bool {
	if call.arena == nil || index < 0 || index >= len(call.args) || state.Reader == nil {
		return false
	}
	node := call.arena.NodeAt(call.args[index])
	if node.Kind != model.ExprName && (node.Kind != model.ExprArray || node.Count != 0) {
		return false
	}
	policy := call.arena.ArenaPolicy()
	actual := flowir.StateName(policy, pkpolicy.NameVariables, call.arena.SymbolValue(node.Symbol()))
	formalBase := flowir.StateName(policy, pkpolicy.NameVariables, formal)
	if separator := strings.IndexByte(formalBase, ':'); separator >= 0 {
		formalBase = formalBase[:separator]
	}
	if actual == "" || formalBase == "" {
		return false
	}
	prefix := flowvalue.AbstractArrayPrefix + actual + ":"
	bound := false
	state.Reader.RangeFacts(func(fact flowstate.FactKey, value flowvalue.Value) bool {
		if !strings.HasPrefix(fact.Name, prefix) || !value.Tracked() {
			return true
		}
		suffix := strings.TrimPrefix(fact.Name, flowvalue.AbstractArrayPrefix+actual)
		bindings[flowvalue.AbstractArrayPrefix+formalBase+suffix] = value
		bound = true
		return true
	})
	return bound
}

func abstractCallSummaryState(state Context, bindings map[string]flowvalue.Value) Context {
	next := Context{Reader: OverlayStateReader{Parent: state.Reader, Values: bindings}}
	if !state.MapMode {
		return next
	}
	env := flowvalue.CloneEnv(state.Values)
	for param, value := range bindings {
		env[param] = value
	}
	next.Values, next.MapMode = env, true
	return next
}

func abstractUnsupportedBuiltinMethod(name string) bool {
	spec, ok := flowir.LookupBuiltinSpec(name)
	return ok && spec.Kind&contracts.BuiltinMethod != 0 && spec.MethodSupport != contracts.BuiltinModeled
}

func evalAbstractCallContext(
	name string,
	call abstractCallIR,
	state Context,
) (flowvalue.Value, bool) {
	if name != "GETDOINGFUNCTION" || len(call.args) != 0 {
		return flowvalue.Value{}, false
	}
	value, ok := state.Reader.LookupFact(flowstate.NewFactKey("$CONTEXT:FUNCTION"))
	return value, ok
}

func evalAbstractBuiltinCall(call abstractCallIR, state Context, name string) flowvalue.Value {
	if !BuiltinAvailableInState(name, state.Reader) {
		return flowvalue.Unknown()
	}
	bounded, hasBound := boundedBuiltinResultForState(name, len(call.args), state.Reader)
	if name == "DT_ROW_SET" && len(call.args) == 5 && hasBound {
		safe := true
		for _, argument := range call.args {
			if ExpressionHasUnsafeCall(call.arena, argument, state.Reader) {
				safe = false
				break
			}
		}
		if safe {
			count := EvalAbstractReaderID(call.arena, call.args[4], state.Reader)
			if count.Known() && count.Min >= 0 {
				bounded.Min = -2
			}
		}
	}
	args, valid := abstractCallArguments(call, state)
	if !valid {
		if hasBound {
			return bounded
		}
		return flowvalue.Unknown()
	}
	if name == "STRFORM" {
		if state.Editor != nil && len(args) == 1 && args[0].Kind == flowvalue.StringValue && strings.ContainsAny(args[0].Text, `{%\`) {
			applyRuntimeFormattedBodyWithContext(args[0].Text, state.Editor, state.StringArray, state.formattedCall, 0)
			return flowvalue.Unknown()
		}
		return abstractSTRFORM(args, state.Reader)
	}
	spec, ok := flowir.LookupBuiltinSpec(name)
	if !ok || spec.Kind&contracts.BuiltinMethod == 0 || spec.MethodSupport != contracts.BuiltinModeled {
		return flowvalue.Unknown()
	}
	evaluator := abstractEvaluatorHandler(spec.Evaluator)
	if evaluator == nil {
		return flowvalue.Unknown()
	}
	return evaluator(name, args, state.Reader, bounded, hasBound)
}

func abstractCallArguments(call abstractCallIR, state Context) ([]flowvalue.Value, bool) {
	indices := call.args
	name := flowir.FunctionReferenceName(state.Policy(), call.name)
	if (name == "GETNUM" || name == "ERDNAME") && len(indices) >= 2 && BuiltinAvailableInState(name, state.Reader) && !flowcertificate.AbstractBuiltinShadowed(state.Reader, name) {
		indices = indices[1:]
	}
	args := make([]flowvalue.Value, len(indices))
	for index, id := range indices {
		args[index] = EvalAbstractStateID(call.arena, id, state)
		if !args[index].Tracked() {
			return nil, false
		}
	}
	return args, true
}

func validBuiltinMethodCallCount(name string, count int) bool {
	return validBuiltinMethodCallCountForEngine(name, count, "")
}

func validBuiltinMethodCallCountForEngine(name string, count int, engine string) bool {
	switch name {
	case "DT_ROW_ADD":
		return count == 4 || count >= 1 && count%2 == 1
	case "DT_ROW_SET":
		return count == 5 || count >= 2 && count%2 == 0
	}
	spec, _ := flowir.LookupBuiltinSpec(name)
	if counts := spec.CountContractsForSemantics(engine); counts != nil {
		_, valid := counts[count]
		return valid
	}
	contract := spec.MethodContractForEngine(engine)
	return contract != nil && count >= contract.Min && (contract.Max < 0 || count <= contract.Max)
}
