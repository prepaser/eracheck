package eval

import (
	model "github.com/prepaser/eracheck/internal/model"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

// evalAbstractAggregateBuiltin evaluates only source-bounded slices whose
// declaration, coordinates, bounds, and element facts are exact.
func evalAbstractAggregateBuiltin(call abstractCallIR, state Context) (flowvalue.Value, bool) {
	kind, axis, ok := flowcertificate.AggregateOperationForFlow(call.name)
	if !ok || call.arena == nil || state.Reader == nil || len(call.args) < 1 || len(call.args) > 3 {
		return flowvalue.Value{}, false
	}
	array := call.arena.NodeAt(call.args[0])
	if array.Kind != model.ExprName && array.Kind != model.ExprArray {
		return flowvalue.Value{}, false
	}
	policy := state.Policy()
	name, nameOK := policy.Normalize(pkpolicy.NameVariables, call.arena.SymbolValue(array.Symbol()))
	if !nameOK || name == "" {
		return flowvalue.Value{}, false
	}
	declaration, declared := aggregateDeclaration(state, name)
	if !declared || !policy.Equal(pkpolicy.NameVariables, declaration.Name, name) || declaration.Source == "" || declaration.File == "" || declaration.Digest == "" ||
		len(declaration.Dimensions) == 0 || !flowcertificate.AggregateShapeSupported(kind, axis, declaration) {
		return flowvalue.Value{}, false
	}
	coordinates, ok := aggregateCoordinates(call.arena, array, state)
	if !ok || !flowcertificate.AggregateSelectorShape(axis, declaration, len(coordinates)) {
		return flowvalue.Value{}, false
	}
	characterCount := -1
	characterCountFact := flowvalue.Value{}
	if declaration.CharacterData {
		count, found := state.Reader.LookupFact(flowstate.NewFactKey("CHARANUM"))
		if !found || !count.IsConstant() || count.Proof == flowvalue.AbstractUnknownProof || count.Min < 0 {
			return flowvalue.Unknown(), false
		}
		characterCountFact = count
		characterCount = count.Min
	}
	if !flowcertificate.AggregateCoordinatesInRange(axis, declaration, coordinates, characterCount) {
		return flowvalue.Unknown(), false
	}
	start := 0
	if len(call.args) >= 2 {
		var ok bool
		start, ok = aggregateBound(call.arena, call.args[1], state)
		if !ok {
			return flowvalue.Value{}, false
		}
	}
	limit := declaration.Dimensions[len(declaration.Dimensions)-1]
	if axis == flowcertificate.AggregateCharacterAxis {
		if characterCount < 0 {
			return flowvalue.Unknown(), false
		}
		limit = characterCount
	}
	end := limit
	if len(call.args) == 3 {
		var ok bool
		end, ok = aggregateBound(call.arena, call.args[2], state)
		if !ok {
			return flowvalue.Value{}, false
		}
	}
	if start < 0 || end < start || end > limit || end-start > flowcertificate.MaxAggregateElements ||
		axis == flowcertificate.AggregateCharacterAxis && start >= limit {
		return flowvalue.Value{}, false
	}
	if start == end && kind != flowcertificate.AggregateSum {
		return flowvalue.Value{}, false
	}

	value, ok := flowcertificate.AggregateFacts(state.Reader, name, kind, start, end, coordinates, axis, policy)
	if ok && declaration.CharacterData {
		value.Dependencies = flowvalue.MergeDependencies(value.Dependencies, "CHARANUM", characterCountFact.Dependencies)
	}
	return value, ok
}

func aggregateDeclaration(state Context, name string) (flowcertificate.AggregateArrayDeclaration, bool) {
	if state.RuntimeProof != nil {
		if state.Statement == 0 {
			return flowcertificate.AggregateArrayDeclaration{}, false
		}
		owner := state.RuntimeProof.Evidence.Owner(state.Statement)
		witness, ok := state.RuntimeProof.SummaryArrayDeclaration(owner, name)
		if !ok {
			return flowcertificate.AggregateArrayDeclaration{}, false
		}
		if !proofsource.CertifiesArrayAggregateDeclaration(witness, state.Policy()) {
			return flowcertificate.AggregateArrayDeclaration{}, false
		}
		return flowcertificate.AggregateArrayDeclaration{
			Name: witness.Name, Source: witness.Source, File: witness.File,
			Digest: witness.Digest, Dimensions: append([]int(nil), witness.Dimensions...),
			CharacterData: witness.CharacterData,
		}, true
	}
	declarations, ok := state.Reader.(flowcertificate.AggregateArrayDeclarationReader)
	if !ok {
		return flowcertificate.AggregateArrayDeclaration{}, false
	}
	return declarations.AggregateArrayDeclaration(name)
}

func aggregateCoordinates(arena *flowir.Arena, array model.ExprNode, state Context) ([]int, bool) {
	coordinates := make([]int, int(array.Count))
	for index := range int(array.Count) {
		value := EvalAbstractStateID(arena, arena.ArgumentAt(int(array.Left)+index), state)
		if !value.IsConstant() || value.Proof == flowvalue.AbstractUnknownProof {
			return nil, false
		}
		coordinates[index] = value.Min
	}
	return coordinates, true
}

func aggregateBound(arena *flowir.Arena, id model.ExprID, state Context) (int, bool) {
	value := EvalAbstractStateID(arena, id, state)
	return value.Min, value.IsConstant() && value.Proof != flowvalue.AbstractUnknownProof
}
