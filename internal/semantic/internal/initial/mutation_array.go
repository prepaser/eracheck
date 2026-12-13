package initial

import (
	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

func (e *Engine) loaderNamedArrayMutationStatus(functionName string, reader expr.Reader, node model.ExprNode, constants map[string]int) namedReadStatus {
	selectors := reader.ExprArgs(node)
	indices := make([]int, len(selectors))
	for i, selector := range selectors {
		value, known := e.loaderSelectorValue(functionName, reader, selector, constants)
		if !known {
			return namedReadUnknown
		}
		indices[i] = value
	}
	return e.loaderArrayMutationStatus(functionName, reader.Symbol(node.Symbol()), indices)
}

func (e *Engine) loaderZeroAliasScope(functionName, name string) (symbols.ScopeKey, bool, bool) {
	var key symbols.ScopeKey
	local := false
	if scope, ok := e.host.Scope(functionName); ok {
		if variable, found := scope.Variable(name); found {
			if !variable.TypeKnown || variable.Count > 1 || variable.Ref || variable.String || variable.Constant || variable.Character || variable.UnknownArray || len(variable.Dimensions) != 1 || variable.Dimensions[0] <= 0 {
				return key, false, false
			}
			local, key = true, scope.Key
		}
	}
	if !local {
		if variable, found := e.host.Global(name); found {
			if !variable.Known || variable.Count != 1 || variable.String || variable.Constant || variable.Character || variable.UnknownArray || len(variable.Dimensions) != 1 || variable.Dimensions[0] <= 0 {
				return key, false, false
			}
		} else {
			spec, ok := contracts.SystemVariable(name)
			if !ok || spec.Storage != contracts.VariableGlobal || spec.Value != contracts.VariableInteger || spec.Rank != 1 || !spec.Writable ||
				!e.host.MetadataSystemVariable(name) || e.loaderVariableSizeFacts.Forbidden[name] || e.loaderVariableSizeFacts.Unknown[name] {
				return key, false, false
			}
		}
	}
	return key, local, true
}

func (e *Engine) setLoaderZeroAlias(functionName, name string, value int, globals, locals map[string]int) bool {
	key, local, ok := e.loaderZeroAliasScope(functionName, name)
	if !ok {
		return false
	}
	if local {
		e.setLocalScalar(key, name, scalarFact{value: value, known: true, exact: true})
		if _, exists := e.facts.localArrays[key][name]; exists {
			e.setLoaderArrayValue(key, name, 0, value, true)
		}
	} else {
		e.facts.globalValues[name] = scalarFact{value: value, known: true, exact: true}
		if _, exists := e.facts.globalArrays[name]; exists {
			e.setLoaderArrayValue(symbols.ScopeKey{}, name, 0, value, false)
		}
		if globals != nil {
			globals[name] = value
		}
	}
	if locals != nil {
		locals[name] = value
	}
	return true
}

func (e *Engine) mutateLoaderZeroAlias(functionName, name string, increment bool, globals, locals map[string]int) bool {
	key, local, ok := e.loaderZeroAliasScope(functionName, name)
	if !ok {
		return false
	}
	var value int
	var known, exact bool
	if local {
		value, known, exact, _ = e.facts.LocalValue(key, name)
		if !exact {
			if current, ok := locals[name]; ok {
				value, known, exact = current, true, true
			}
		}
		if !exact {
			value, known, exact, _ = e.facts.LocalArrayElement(key, name, 0)
			if fact, exists := e.facts.localArrays[key][name]; exists && fact.zero && !fact.unknown {
				value, known, exact = fact.values[0], true, true
			}
		}
	} else {
		if current, ok := globals[name]; ok {
			value, known, exact = current, true, true
		} else if current, ok := locals[name]; ok {
			value, known, exact = current, true, true
		} else {
			value, known, exact, _ = e.facts.GlobalValue(name)
		}
		if !exact {
			value, known, exact, _ = e.facts.GlobalArrayElement(name, 0)
			if fact, exists := e.facts.globalArrays[name]; exists && fact.zero && !fact.unknown {
				value, known, exact = fact.values[0], true, true
			}
		}
	}
	if !known || !exact {
		e.invalidateLoaderMutation(functionName, name, globals)
		delete(locals, name)
		return true
	}
	return e.setLoaderZeroAlias(functionName, name, mutatedValue(value, increment), globals, locals)
}

func (e *Engine) loaderArrayMutationResolved(functionName, raw string) bool {
	name, ok := e.host.Policy().Runtime().Normalize(model.NameVariables, raw)
	if !ok || name == "" {
		return false
	}
	if certainty, ok := e.host.(interface{ NamedVariableCertain(string, string) bool }); !ok || !certainty.NamedVariableCertain(functionName, raw) {
		return false
	}
	if scope, exists := e.host.Scope(functionName); exists {
		if variable, found := scope.Variable(name); found {
			return variable.TypeKnown && variable.Count <= 1 && !variable.String && !variable.Constant
		}
	}
	if variable, found := e.host.Global(name); found {
		return variable.Known && variable.Count == 1 && !variable.String && !variable.Constant
	}
	spec, known := contracts.SystemVariable(name)
	return known && spec.Value == contracts.VariableInteger && spec.Writable && e.host.MetadataSystemVariable(name) &&
		!e.loaderVariableSizeFacts.Forbidden[name] && !e.loaderVariableSizeFacts.Unknown[name]
}

func (e *Engine) loaderArrayMutationStatus(functionName, raw string, indices []int) namedReadStatus {
	name, ok := e.host.Policy().Runtime().Normalize(model.NameVariables, raw)
	if !ok || name == "" {
		return namedReadUnknown
	}
	if certainty, ok := e.host.(interface{ NamedVariableCertain(string, string) bool }); !ok || !certainty.NamedVariableCertain(functionName, raw) {
		return namedReadUnknown
	}
	var dimensions []int
	if scope, exists := e.host.Scope(functionName); exists {
		if variable, found := scope.Variable(name); found {
			if !variable.TypeKnown || variable.Count > 1 || variable.Character || variable.Ref || variable.UnknownArray {
				return namedReadUnknown
			}
			if variable.String || variable.Constant {
				return namedReadInvalid
			}
			dimensions = variable.Dimensions
			return loaderArrayIndicesStatus(dimensions, indices)
		}
	}
	if variable, found := e.host.Global(name); found {
		if !variable.Known || variable.Count != 1 || variable.Character || variable.UnknownArray {
			return namedReadUnknown
		}
		if variable.String || variable.Constant {
			return namedReadInvalid
		}
		return loaderArrayIndicesStatus(variable.Dimensions, indices)
	}
	spec, known := contracts.SystemVariable(name)
	if !known || spec.Storage != contracts.VariableGlobal || spec.Value != contracts.VariableInteger ||
		!e.host.MetadataSystemVariable(name) || e.loaderVariableSizeFacts.Forbidden[name] || e.loaderVariableSizeFacts.Unknown[name] {
		return namedReadUnknown
	}
	if !spec.Writable {
		return namedReadInvalid
	}
	if len(indices) != int(spec.Rank) {
		return namedReadInvalid
	}
	if bounds, ok := e.loaderVariableSizeFacts.Bounds[name]; ok {
		return loaderArrayIndicesStatus(bounds, indices)
	}
	if len(indices) == 1 {
		if indices[0] < 0 {
			return namedReadInvalid
		}
		// COUNT defaults to 1000 entries; explicit nonzero sizes have a minimum of 100.
		if indices[0] == 0 || name == "COUNT" && indices[0] < 100 {
			return namedReadValid
		}
	}
	return namedReadUnknown
}

func loaderArrayIndicesStatus(dimensions, indices []int) namedReadStatus {
	if len(dimensions) == 0 {
		return namedReadUnknown
	}
	if len(indices) != len(dimensions) {
		return namedReadInvalid
	}
	for i, index := range indices {
		if dimensions[i] <= 0 {
			return namedReadUnknown
		}
		if index < 0 || index >= dimensions[i] {
			return namedReadInvalid
		}
	}
	return namedReadValid
}
