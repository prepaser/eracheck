package eval

import (
	model "github.com/prepaser/eracheck/internal/model"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

const AbstractERDDependency = "$CATALOG:ERD"

func evalAbstractERDCall(call abstractCallIR, state Context, name string) (flowvalue.Value, bool) {
	if name != "ERDNAME" && name != "GETNUM" && name != "GETNUMB" || len(call.args) < 2 || len(call.args) > 3 {
		return flowvalue.Value{}, false
	}
	variable, ok := erdVariableArgument(call.arena, call.args[0], name != "GETNUMB")
	if !ok {
		return flowvalue.Value{}, false
	}
	dimension, explicit, ok := erdDimensionArgument(call, state, name == "ERDNAME" || name == "GETNUM")
	if !ok {
		return flowvalue.Value{}, false
	}
	if name == "ERDNAME" {
		index, ok := erdIntegerArgument(call, state, 1)
		if !ok {
			return flowvalue.Value{}, false
		}
		capability, found := flowcertificate.LookupERDAuthority(state.Reader, variable, dimension, explicit)
		if found {
			value, queryOK := capability.QueryName(variable, index, dimension, explicit)
			found = queryOK
			if found {
				return flowvalue.WithAbstractDependency(flowvalue.StringConstant(value), flowvalue.AbstractCallProof, AbstractERDDependency), true
			}
		}
		if !found {
			return flowvalue.Value{}, false
		}
		return flowvalue.Value{}, false
	}
	if name != "GETNUM" && name != "GETNUMB" {
		return flowvalue.Value{}, false
	}
	alias, ok := erdStringArgument(call.arena, call.args[1])
	if !ok {
		return flowvalue.Value{}, false
	}
	capability, found := flowcertificate.LookupERDAuthority(state.Reader, variable, dimension, explicit)
	if !found {
		return flowvalue.Value{}, false
	}
	value, found := capability.QueryIndex(variable, alias, dimension, explicit)
	if !found {
		return flowvalue.Value{}, false
	}
	return flowvalue.WithAbstractDependency(flowvalue.Constant(value), flowvalue.AbstractCallProof, AbstractERDDependency), true
}

func erdVariableArgument(arena *flowir.Arena, id model.ExprID, literal bool) (string, bool) {
	if arena == nil || !arena.Contains(id) {
		return "", false
	}
	node := arena.NodeAt(id)
	if literal && node.Kind != model.ExprName {
		return "", false
	}
	if !literal && node.Kind != model.ExprString {
		return "", false
	}
	value := arena.SymbolValue(node.Symbol())
	return value, value != ""
}

func erdStringArgument(arena *flowir.Arena, id model.ExprID) (string, bool) {
	if arena == nil || !arena.Contains(id) {
		return "", false
	}
	node := arena.NodeAt(id)
	if node.Kind != model.ExprString {
		return "", false
	}
	value := arena.SymbolValue(node.Symbol())
	return value, true
}

func erdIntegerArgument(call abstractCallIR, state Context, index int) (int, bool) {
	if index < 0 || index >= len(call.args) {
		return 0, false
	}
	if call.arena == nil || !call.arena.Contains(call.args[index]) || call.arena.NodeAt(call.args[index]).Kind != model.ExprInteger {
		return 0, false
	}
	value := call.ArgumentState(index, state)
	if !value.IsConstant() {
		return 0, false
	}
	return value.Min, true
}

func erdDimensionArgument(call abstractCallIR, state Context, optional bool) (int, bool, bool) {
	if !optional {
		return 1, false, true
	}
	if len(call.args) == 2 {
		return 1, false, true
	}
	dimension, ok := erdIntegerArgument(call, state, 2)
	return dimension, true, ok && dimension >= 1 && dimension <= 3
}
