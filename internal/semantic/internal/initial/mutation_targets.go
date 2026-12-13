package initial

import (
	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

func (e *Engine) mutateLoaderTarget(functionName string, store expr.Reader, id model.ExprID, increment bool, globalConstants, scopeConstants map[string]int) {
	node, ok := store.Expr(id)
	if !ok {
		return
	}
	name := e.host.Policy().Variable(store.Symbol(node.Symbol()))
	if scope, exists := e.host.Scope(functionName); exists {
		if _, local := scope.Variable(name); local {
			switch node.Kind {
			case model.ExprName:
				if e.mutateLoaderZeroAlias(functionName, name, increment, globalConstants, scopeConstants) {
					return
				}
				if value, known, exact, _ := e.facts.LocalValue(scope.Key, name); known && exact {
					e.setLocalScalar(scope.Key, name, scalarFact{value: mutatedValue(value, increment), known: true, exact: true})
					scopeConstants[name] = mutatedValue(value, increment)
				}
			case model.ExprArray:
				args := store.ExprArgs(node)
				if len(args) != 1 {
					e.invalidateLoaderMutation(functionName, name, globalConstants)
					delete(scopeConstants, name)
					return
				}
				index, known := e.loaderSelectorValue(functionName, store, args[0], scopeConstants)
				if known && index >= 0 {
					if index == 0 && e.mutateLoaderZeroAlias(functionName, name, increment, globalConstants, scopeConstants) {
						return
					}
					e.mutateLoaderArray(scope.Key, name, index, increment, true)
				} else {
					e.invalidateLoaderMutation(functionName, name, globalConstants)
					delete(scopeConstants, name)
				}
			}
			return
		}
	}
	switch node.Kind {
	case model.ExprName:
		if e.mutateLoaderZeroAlias(functionName, name, increment, globalConstants, scopeConstants) {
			return
		}
		if value, ok := globalConstants[name]; ok {
			value = mutatedValue(value, increment)
			globalConstants[name] = value
			scopeConstants[name] = value
			e.facts.globalValues[name] = scalarFact{value: value, known: true, exact: true}
		} else if value, known, exact, _ := e.facts.GlobalValue(name); known && exact {
			value = mutatedValue(value, increment)
			scopeConstants[name] = value
			e.facts.globalValues[name] = scalarFact{value: value, known: true, exact: true}
		}
	case model.ExprArray:
		args := store.ExprArgs(node)
		if len(args) != 1 {
			e.invalidateLoaderMutation(functionName, name, globalConstants)
			delete(scopeConstants, name)
			return
		}
		index, known := e.loaderSelectorValue(functionName, store, args[0], scopeConstants)
		if known && index >= 0 {
			if index == 0 && e.mutateLoaderZeroAlias(functionName, name, increment, globalConstants, scopeConstants) {
				return
			}
			e.mutateLoaderArray(symbols.ScopeKey{}, name, index, increment, false)
		} else {
			e.invalidateLoaderMutation(functionName, name, globalConstants)
			delete(scopeConstants, name)
		}
	}
}

func (e *Engine) setLocalScalar(scope symbols.ScopeKey, name string, fact scalarFact) {
	values := e.facts.localValues[scope]
	if values == nil {
		values = map[string]scalarFact{}
		e.facts.localValues[scope] = values
	}
	values[name] = fact
}

func mutatedValue(value int, increment bool) int {
	if increment {
		return value + 1
	}
	return value - 1
}

func (e *Engine) invalidateLoaderMutation(functionName, name string, constants map[string]int) {
	name = e.host.Policy().Variable(name)
	if scope, ok := e.host.Scope(functionName); ok {
		if _, local := scope.Variable(name); local {
			if fact, initialized := e.facts.localValues[scope.Key][name]; initialized && fact.known {
				e.facts.localValues[scope.Key][name] = scalarFact{known: true}
			} else {
				delete(e.facts.localValues[scope.Key], name)
			}
			if _, initialized := e.facts.localArrays[scope.Key][name]; initialized {
				e.facts.localArrays[scope.Key][name] = arrayFact{unknown: true}
			} else {
				delete(e.facts.localArrays[scope.Key], name)
			}
			return
		}
	}
	delete(constants, name)
	if fact, initialized := e.facts.globalValues[name]; initialized && fact.known {
		// The write is possible but its value is not. Keep loader-time
		// initialization available to metadata validation without publishing an
		// exact constant.
		e.facts.globalValues[name] = scalarFact{known: true}
	} else {
		delete(e.facts.globalValues, name)
	}
	if _, initialized := e.facts.globalArrays[name]; initialized {
		e.facts.globalArrays[name] = arrayFact{unknown: true}
	} else {
		delete(e.facts.globalArrays, name)
	}
	if e.host.MetadataSystemVariable(name) {
		e.facts.globalValues[name] = scalarFact{}
	}
}

func (e *Engine) mutateLoaderArray(scope symbols.ScopeKey, name string, index int, increment, local bool) {
	if index < 0 {
		return
	}
	var arrays map[string]arrayFact
	if local {
		arrays = e.facts.localArrays[scope]
		if arrays == nil {
			arrays = map[string]arrayFact{}
			e.facts.localArrays[scope] = arrays
		}
	} else {
		arrays = e.facts.globalArrays
	}
	fact := arrays[name]
	if fact.unknown {
		return
	}
	if fact.values == nil {
		fact.values = map[int]int{}
	}
	if fact.known == nil {
		fact.known = map[int]bool{}
	}
	if fact.faults == nil {
		fact.faults = map[int]string{}
	}
	if fact.zero {
		value := 0
		if previous, ok := fact.values[index]; ok {
			value = previous
		}
		fact.known[index] = true
		fact.values[index] = mutatedValue(value, increment)
		delete(fact.faults, index)
		arrays[name] = fact
		return
	}
	if fact.known[index] {
		if value, ok := fact.values[index]; ok {
			fact.values[index] = mutatedValue(value, increment)
			arrays[name] = fact
			return
		}
		delete(arrays, name)
		return
	}
	if fact.hasTail && index >= fact.tail {
		fact.known[index] = true
		fact.values[index] = mutatedValue(0, increment)
		arrays[name] = fact
		return
	}
}

func (e *Engine) loaderMutationTargets(functionName string, reader expr.Reader, id model.ExprID) (map[string]bool, bool) {
	targets := map[string]bool{}
	all := false
	var visit func(model.ExprID)
	visit = func(current model.ExprID) {
		if all {
			return
		}
		node, ok := reader.Expr(current)
		if !ok {
			all = true
			return
		}
		if node.Kind == model.ExprUnary {
			op := reader.Symbol(node.Symbol())
			if op == "++" || op == "--" || op == "++post" || op == "--post" {
				child, childOK := reader.Expr(node.Left)
				if childOK && (child.Kind == model.ExprName || child.Kind == model.ExprArray) {
					raw := reader.Symbol(child.Symbol())
					if name, known := e.host.Policy().Runtime().Normalize(model.NameVariables, raw); known {
						targets[name] = true
					} else {
						all = true
					}
				}
			}
			visit(node.Left)
			return
		}
		if node.Kind == model.ExprCall {
			args := reader.ExprArgs(node)
			name, known := e.host.Policy().Runtime().Normalize(model.NameFunctions, reader.Symbol(node.Symbol()))
			if !known {
				all = true
				return
			}
			if name == "GETVAR" || name == "GETVARS" {
				nested, nestedAll, _ := e.loaderNamedReadEffects(functionName, reader, current)
				for target := range nested {
					targets[target] = true
				}
				all = all || nestedAll
			}
			if name == "REGEXPMATCH" && len(args) == 4 {
				if output, outputOK := reader.Expr(args[2]); outputOK && (output.Kind == model.ExprName || output.Kind == model.ExprArray) {
					targets[e.host.Policy().Variable(reader.Symbol(output.Symbol()))] = true
				}
			}
			if name == "MAP_GETKEYS" && !e.additionalResourceDefinitelyAbsent(name, reader, args) && mapGetKeysOutputEnabled(e, reader, args) {
				targets["RESULT"] = true
				if len(args) == 3 {
					if output, outputOK := reader.Expr(args[1]); outputOK && (output.Kind == model.ExprName || output.Kind == model.ExprArray) {
						targets[e.host.Policy().Variable(reader.Symbol(output.Symbol()))] = true
					}
				}
			}
			if name == "DT_SELECT" && !e.additionalResourceDefinitelyAbsent(name, reader, args) {
				if len(args) == 4 {
					if output, outputOK := reader.Expr(args[3]); outputOK && (output.Kind == model.ExprName || output.Kind == model.ExprArray) {
						targets[e.host.Policy().Variable(reader.Symbol(output.Symbol()))] = true
					}
				} else {
					targets["RESULT"] = true
				}
			}
			if name == "SETVAR" || name == "VARSETEX" {
				if len(args) == 0 {
					all = true
				} else if target, targetOK := reader.Expr(args[0]); !targetOK || target.Kind != model.ExprString || target.FormattedDynamic() {
					all = true
				} else {
					targetStore := model.NewExprStore()
					targetID, parsed := model.ParseExpression(&targetStore, reader.Symbol(target.Symbol()))
					if !parsed {
						all = true
					} else if targetNode, targetNodeOK := targetStore.Node(targetID); !targetNodeOK || targetNode.Kind != model.ExprName && targetNode.Kind != model.ExprArray {
						all = true
					} else {
						name, known := e.host.Policy().Runtime().Normalize(model.NameVariables, targetStore.Symbol(targetNode.Symbol()))
						if !known {
							all = true
							return
						}
						targets[name] = true
						nested, nestedAll := e.loaderMutationTargets(functionName, &targetStore, targetID)
						for target := range nested {
							targets[target] = true
						}
						all = all || nestedAll
					}
				}
			}
			start := 0
			if loaderReferenceBuiltin(name) {
				start = 1
			}
			for index := start; index < len(args); index++ {
				if e.loaderReferenceSelectorIgnored(functionName, name, reader, args, index, nil) {
					continue
				}
				if loaderCallInputDefinitelySkips(name, reader, args, index) {
					continue
				}
				visit(args[index])
			}
			return
		}
		if node.Kind == model.ExprString && node.FormattedDynamic() {
			if node.FormattedSource() == 0 {
				all = true
				return
			}
			expressions, complete := FormattedExpressions(reader.Symbol(node.FormattedSource()), e.host.Policy().Runtime())
			if !complete {
				all = true
				return
			}
			for _, source := range expressions {
				store, id, ok := e.cachedExpression(source)
				if !ok {
					all = true
					continue
				}
				nested, nestedAll := e.loaderMutationTargets(functionName, store, id)
				for name := range nested {
					targets[name] = true
				}
				all = all || nestedAll
			}
			return
		}
		for _, child := range expressionChildren(reader, node) {
			visit(child)
		}
	}
	visit(id)
	return targets, all
}

func (e *Engine) additionalResourceDefinitelyAbsent(name string, reader expr.Reader, args []model.ExprID) bool {
	key, ok := additionalResourceGuardKey(name, reader, args)
	if !ok || e.loaderResourcesUnknown || e.loaderResourcesOrderUnknown {
		return false
	}
	state, exists := e.loaderResources[key]
	return exists && state == loaderResourceAbsent
}

func mapGetKeysOutputEnabled(e *Engine, reader expr.Reader, args []model.ExprID) bool {
	if len(args) != 2 && len(args) != 3 {
		return false
	}
	flag := args[len(args)-1]
	result := expr.EvaluateID(reader, flag, nil, e.host.Policy().Variable, e.host.ResolveLoaderInteger)
	return !result.Known || result.Fault != "" || result.Value != 0
}

func expressionChildren(reader expr.Reader, node model.ExprNode) []model.ExprID {
	switch node.Kind {
	case model.ExprUnary:
		return []model.ExprID{node.Left}
	case model.ExprBinary:
		return []model.ExprID{node.Left, node.Right}
	case model.ExprConditional:
		return []model.ExprID{node.Left, node.Right, node.Third}
	case model.ExprCall, model.ExprArray:
		return reader.ExprArgs(node)
	default:
		return nil
	}
}

func loaderReferenceBuiltin(name string) bool {
	switch name {
	case "ERDNAME", "GETNUM":
		return true
	default:
		return false
	}
}

func (e *Engine) loaderReferenceSelectorIgnored(functionName, name string, reader expr.Reader, args []model.ExprID, index int, constants map[string]int) bool {
	if name == "REGEXPMATCH" && len(args) == 4 && index == 3 {
		return e.stringArrayReference(functionName, reader, args[index])
	}
	if name == "MAP_GETKEYS" && len(args) == 3 && index == 1 {
		return e.stringArrayReference(functionName, reader, args[index])
	}
	if name == "DT_ROW_REMOVE" && len(args) == 3 && index == 1 {
		return e.integerArrayReference(functionName, reader, args[index])
	}
	if name == "DT_TOXML" && len(args) == 2 && index == 1 {
		return e.stringArrayReference(functionName, reader, args[index])
	}
	if index != 2 || len(args) < 3 {
		return false
	}
	switch name {
	case "XML_GET", "XML_GET_BYNAME":
		return e.stringArrayReference(functionName, reader, args[index])
	case "REPLACE":
		if len(args) != 4 {
			return false
		}
		mode := expr.EvaluateID(reader, args[3], constants, nil, nil)
		return mode.Known && mode.Fault == "" && int32(mode.Value) == 1 && e.stringArrayReference(functionName, reader, args[index])
	default:
		return false
	}
}

func (e *Engine) integerArrayReference(functionName string, reader expr.Reader, id model.ExprID) bool {
	node, ok := reader.Expr(id)
	if !ok || node.Kind != model.ExprArray {
		return false
	}
	name := e.host.Policy().Variable(reader.Symbol(node.Symbol()))
	if scope, exists := e.host.Scope(functionName); exists {
		if symbol, found := scope.Variable(name); found {
			return !symbol.String && !symbol.Character && len(symbol.Dimensions) == 1
		}
	}
	if symbol, found := e.host.Global(name); found {
		return !symbol.String && !symbol.Character && len(symbol.Dimensions) == 1
	}
	if declaration, _, found := contracts.SystemVariableDeclaration(name); found {
		return !declaration.String && !declaration.Character && len(declaration.Dimensions) == 1
	}
	return false
}

func (e *Engine) loaderReferenceSelectorUnknown(functionName, name string, reader expr.Reader, args []model.ExprID, index int, constants map[string]int) bool {
	if name != "REPLACE" || index != 2 || len(args) != 4 || !e.stringArrayReference(functionName, reader, args[index]) {
		return false
	}
	mode := expr.EvaluateID(reader, args[3], constants, nil, nil)
	return !mode.Known || mode.Fault != ""
}

func (e *Engine) stringArrayReference(functionName string, reader expr.Reader, id model.ExprID) bool {
	node, ok := reader.Expr(id)
	if !ok || node.Kind != model.ExprArray {
		return false
	}
	name := e.host.Policy().Variable(reader.Symbol(node.Symbol()))
	if scope, exists := e.host.Scope(functionName); exists {
		if symbol, found := scope.Variable(name); found {
			return symbol.String && !symbol.Character
		}
	}
	if symbol, found := e.host.Global(name); found {
		return symbol.String && !symbol.Character
	}
	if declaration, _, found := contracts.SystemVariableDeclaration(name); found {
		return declaration.String && !declaration.Character
	}
	return false
}
