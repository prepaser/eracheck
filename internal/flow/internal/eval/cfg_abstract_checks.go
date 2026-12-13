package eval

import (
	"github.com/prepaser/eracheck/internal/contracts"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"strings"

	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
)

func applyDiagnosticNamedVariableSetter(call abstractCallIR, state Context) flowvalue.Value {
	if call.arena == nil || state.Editor == nil {
		return flowvalue.Unknown()
	}
	order := contracts.MethodArgumentOrder("VARSETEX", len(call.args), false)
	if order == nil {
		order = make([]int, len(call.args))
		for index := range order {
			order[index] = index
		}
	}
	var target, value flowvalue.Value
	for _, index := range order {
		if index < 0 || index >= len(call.args) {
			continue
		}
		argument := call.args[index]
		current := EvalAbstractStateID(call.arena, argument, state)
		switch index {
		case 0:
			target = current
		case 1:
			value = current
		}
	}
	if target.Kind != flowvalue.StringValue || !value.Tracked() {
		return flowvalue.Unknown()
	}
	canonical, valid := pklineage.CanonicalNamedVariableTarget(target.Text, state.Policy())
	if !valid || strings.Contains(canonical, ":") {
		return flowvalue.Unknown()
	}
	name := flowcertificate.ScopedVariableName(state.Reader, state.Policy(), canonical)
	if name != "" {
		state.Editor.SetFact(flowstate.NewFactKey(name), value)
	}
	return flowvalue.Unknown()
}
