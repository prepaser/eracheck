package eval

import (
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"github.com/prepaser/eracheck/internal/model"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func EvalAbstractReaderID(
	arena *flowir.Arena,
	id model.ExprID,
	reader flowstate.Reader,
) flowvalue.Value {
	if state, ok := reader.(MapStateView); ok {
		return EvalAbstractStateID(arena, id, Context{Reader: reader, Values: state.Values, MapMode: true})
	}
	if state, ok := reader.(MapStateAccess); ok {
		return EvalAbstractStateID(arena, id, Context{Reader: reader, Values: flowvalue.Env(state), MapMode: true})
	}
	return EvalAbstractStateID(arena, id, Context{Reader: reader})
}

func ReaderExistCSV(reader flowstate.Reader) (proofsource.ExistCSVCapability, bool) {
	return flowcertificate.LookupExistCSVAuthority(reader)
}

func EvalAbstractRuntimeReaderID(
	arena *flowir.Arena,
	id model.ExprID,
	reader flowstate.Reader,
	runtimeProof *flowcertificate.SourceAuthorities,
	statement model.StatementID,
) flowvalue.Value {
	state := Context{Reader: reader, RuntimeProof: runtimeProof, Statement: statement}
	if values, ok := reader.(MapStateView); ok {
		state.Values, state.MapMode = values.Values, true
	}
	if values, ok := reader.(MapStateAccess); ok {
		state.Values, state.MapMode = flowvalue.Env(values), true
	}
	return EvalAbstractStateID(arena, id, state)
}

func AbstractArrayKeyReaderID(
	arena *flowir.Arena,
	node model.ExprNode,
	reader flowstate.Reader,
) (string, bool) {
	state := Context{Reader: reader}
	if values, ok := reader.(MapStateView); ok {
		state.Values, state.MapMode = values.Values, true
	}
	if values, ok := reader.(MapStateAccess); ok {
		state.Values, state.MapMode = flowvalue.Env(values), true
	}
	return abstractArrayKeyStateID(arena, node, state)
}
