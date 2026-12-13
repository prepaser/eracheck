package initial

import (
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
)

type namedReadStatus uint8

const (
	namedReadUnknown namedReadStatus = iota
	namedReadValid
	namedReadInvalid
)

func (e *Engine) loaderNamedReadLiteral(reader expr.Reader, args []model.ExprID) (*model.ExprStore, model.ExprNode, bool) {
	if len(args) != 1 {
		return nil, model.ExprNode{}, false
	}
	argument, ok := reader.Expr(args[0])
	if !ok || argument.Kind != model.ExprString || argument.FormattedDynamic() {
		return nil, model.ExprNode{}, false
	}
	source := reader.Symbol(argument.Symbol())
	if strings.ContainsRune(source, '\u3000') {
		return nil, model.ExprNode{}, false
	}
	store, id, ok := e.cachedExpression(source)
	if !ok {
		return nil, model.ExprNode{}, false
	}
	node, ok := store.Node(id)
	if !ok || node.Kind != model.ExprName && node.Kind != model.ExprArray {
		return nil, model.ExprNode{}, false
	}
	return store, node, true
}

func (e *Engine) loaderNamedReadTarget(functionName, method string, reader expr.Reader, args []model.ExprID) (*model.ExprStore, model.ExprNode, namedReadStatus) {
	store, node, ok := e.loaderNamedReadLiteral(reader, args)
	if !ok || method != "GETVAR" && method != "GETVARS" {
		return nil, model.ExprNode{}, namedReadUnknown
	}
	raw := store.Symbol(node.Symbol())
	if strings.ContainsRune(raw, '@') {
		return store, node, namedReadUnknown
	}
	name, ok := e.host.Policy().Runtime().Normalize(model.NameVariables, raw)
	if !ok || name == "" {
		return store, node, namedReadUnknown
	}
	certainty, ok := e.host.(interface{ NamedVariableCertain(string, string) bool })
	if !ok || !certainty.NamedVariableCertain(functionName, raw) {
		return store, node, namedReadUnknown
	}
	var dimensions []int
	var stringType, character, unknown bool
	if scope, exists := e.host.Scope(functionName); exists {
		if variable, found := scope.Variable(name); found {
			if !variable.TypeKnown || variable.Count > 1 || variable.Ref || len(variable.Dimensions) == 1 && variable.Dimensions[0] <= 0 {
				return store, node, namedReadUnknown
			}
			dimensions, stringType, character, unknown = variable.Dimensions, variable.String, variable.Character, variable.UnknownArray
			return e.loaderNamedReadShape(store, node, method, dimensions, stringType, character, unknown)
		}
	}
	if variable, found := e.host.Global(name); found {
		if !variable.Known || variable.Count != 1 || len(variable.Dimensions) == 1 && variable.Dimensions[0] <= 0 {
			return store, node, namedReadUnknown
		}
		dimensions, stringType, character, unknown = variable.Dimensions, variable.String, variable.Character, variable.UnknownArray
		return e.loaderNamedReadShape(store, node, method, dimensions, stringType, character, unknown)
	}
	if declaration, known := e.loaderSystemGlobal(name); known {
		return e.loaderNamedReadShape(store, node, method, declaration.Dimensions, declaration.String, declaration.Character, declaration.UnknownArray)
	}
	return store, node, namedReadUnknown
}

func (e *Engine) loaderSystemGlobal(name string) (model.ValueDeclaration, bool) {
	spec, found := contracts.SystemVariable(name)
	if !found || name == "RAND" || e.loaderVariableSizeFacts.Forbidden[name] || e.loaderVariableSizeFacts.Unknown[name] {
		return model.ValueDeclaration{}, false
	}
	engine := e.loaderEngine
	if engine == "" {
		engine = e.host.Policy().Engine()
	}
	switch engine {
	case "emuera-em":
		if !spec.EmueraEM {
			return model.ValueDeclaration{}, false
		}
	case "emuera-1824":
		if !spec.Emuera1824 {
			return model.ValueDeclaration{}, false
		}
	default:
		if !spec.EmueraEM || !spec.Emuera1824 {
			return model.ValueDeclaration{}, false
		}
	}
	declaration, storage, known := contracts.SystemVariableDeclaration(name)
	return declaration, known && storage == contracts.VariableGlobal
}

func (e *Engine) loaderNamedReadShape(store *model.ExprStore, node model.ExprNode, method string, dimensions []int, stringType, character, unknown bool) (*model.ExprStore, model.ExprNode, namedReadStatus) {
	if (method == "GETVARS") != stringType {
		return store, node, namedReadInvalid
	}
	if character || unknown {
		return store, node, namedReadUnknown
	}
	if node.Kind == model.ExprName {
		if len(dimensions) > 1 {
			return store, node, namedReadInvalid
		}
		return store, node, namedReadValid
	}
	if len(dimensions) == 0 {
		return store, node, namedReadUnknown
	}
	if len(store.Args(node)) != len(dimensions) {
		return store, node, namedReadInvalid
	}
	return store, node, namedReadValid
}

func (e *Engine) loaderNamedReadDimensions(functionName string, store *model.ExprStore, node model.ExprNode) []int {
	name, ok := e.host.Policy().Runtime().Normalize(model.NameVariables, store.Symbol(node.Symbol()))
	if !ok {
		return nil
	}
	if scope, exists := e.host.Scope(functionName); exists {
		if variable, found := scope.Variable(name); found {
			return variable.Dimensions
		}
	}
	if variable, found := e.host.Global(name); found {
		return variable.Dimensions
	}
	if declaration, storage, found := contracts.SystemVariableDeclaration(name); found && storage == contracts.VariableGlobal {
		if bounds := e.loaderVariableSizeFacts.Bounds[name]; len(bounds) == len(declaration.Dimensions) {
			return bounds
		}
		return declaration.Dimensions
	}
	return nil
}

func (e *Engine) loaderNamedReadGuaranteedZeroIndex(functionName string, store *model.ExprStore, node model.ExprNode, index, minimum, maximum int) bool {
	if index != 0 || minimum != 0 || maximum != 0 {
		return false
	}
	name, ok := e.host.Policy().Runtime().Normalize(model.NameVariables, store.Symbol(node.Symbol()))
	if !ok || name != "RESULT" && name != "RESULTS" {
		return false
	}
	if bounds, exists := e.loaderVariableSizeFacts.Bounds[name]; exists && (len(bounds) != 1 || bounds[0] <= 0) {
		return false
	}
	if scope, exists := e.host.Scope(functionName); exists {
		if _, found := scope.Variable(name); found {
			return false
		}
	}
	_, global := e.host.Global(name)
	return !global && !e.loaderVariableSizeFacts.Forbidden[name] && !e.loaderVariableSizeFacts.Unknown[name]
}

func (e *Engine) loaderNamedReadSelectorRange(functionName string, reader expr.Reader, selector model.ExprID, constants map[string]int) (int, int, bool) {
	if value, known := e.loaderSelectorValue(functionName, reader, selector, constants); known {
		return value, value, true
	}
	node, ok := reader.Expr(selector)
	if !ok {
		return 0, 0, false
	}
	if node.Kind == model.ExprConditional {
		if condition, known := loaderPureInteger(reader, node.Left); known {
			if condition != 0 {
				return e.loaderNamedReadSelectorRange(functionName, reader, node.Right, constants)
			}
			return e.loaderNamedReadSelectorRange(functionName, reader, node.Third, constants)
		}
	}
	if node.Kind != model.ExprCall {
		return 0, 0, false
	}
	name := e.host.Policy().Function(reader.Symbol(node.Symbol()))
	if name != "MAP_CREATE" && name != "MAP_RELEASE" {
		return 0, 0, false
	}
	resolver, ok := e.host.(interface{ BuiltinResolved(string) bool })
	if !ok || !resolver.BuiltinResolved(name) {
		return 0, 0, false
	}
	args := reader.ExprArgs(node)
	if len(args) != 1 {
		return 0, 0, false
	}
	argument, ok := reader.Expr(args[0])
	if !ok || argument.Kind != model.ExprString || argument.FormattedDynamic() {
		return 0, 0, false
	}
	if name == "MAP_RELEASE" {
		return 1, 1, true
	}
	return 0, 1, true
}

func (e *Engine) loaderNamedReadEffects(functionName string, reader expr.Reader, id model.ExprID) (map[string]bool, bool, bool) {
	call, ok := reader.Expr(id)
	if !ok || call.Kind != model.ExprCall {
		return nil, true, true
	}
	return e.loaderNamedReadSelectorEffects(functionName, reader, reader.ExprArgs(call))
}

func (e *Engine) loaderNamedReadSelectorEffects(functionName string, reader expr.Reader, args []model.ExprID) (map[string]bool, bool, bool) {
	if e.namedReadDepth == 0 {
		e.namedReadVisits = 0
	}
	if e.namedReadDepth >= 32 || e.namedReadVisits >= 256 {
		return nil, true, true
	}
	e.namedReadVisits++
	e.namedReadDepth++
	defer func() { e.namedReadDepth-- }()
	store, node, ok := e.loaderNamedReadLiteral(reader, args)
	if !ok {
		return nil, true, true
	}
	if node.Kind != model.ExprArray {
		return nil, false, false
	}
	targets := map[string]bool{}
	all, resources := false, false
	for _, selector := range store.Args(node) {
		if e.loaderNamedReadOpaque(store, selector) {
			return targets, true, true
		}
		nested, unknown := e.loaderMutationTargets(functionName, store, selector)
		for name := range nested {
			targets[name] = true
		}
		all = all || unknown
		resources = resources || e.loaderResourceMutationPossible(store, selector)
	}
	return targets, all, resources || all
}

func (e *Engine) loaderNamedReadOpaque(reader expr.Reader, id model.ExprID) bool {
	if e.namedReadVisits >= 256 {
		return true
	}
	e.namedReadVisits++
	node, ok := reader.Expr(id)
	if !ok {
		return true
	}
	if node.Kind == model.ExprCall {
		resolver, ok := e.host.(interface{ BuiltinResolved(string) bool })
		name := reader.Symbol(node.Symbol())
		if _, known := e.host.Policy().Runtime().Normalize(model.NameFunctions, name); !known || !ok || !resolver.BuiltinResolved(name) {
			return true
		}
	}
	if node.Kind == model.ExprString && node.FormattedDynamic() {
		return true
	}
	if node.Kind == model.ExprBinary {
		if e.loaderNamedReadOpaque(reader, node.Left) {
			return true
		}
		op := reader.Symbol(node.Symbol())
		if value, known := loaderPureInteger(reader, node.Left); known {
			if _, short := contracts.ShortCircuit(op, value, true); short {
				return false
			}
		}
		return e.loaderNamedReadOpaque(reader, node.Right)
	}
	if node.Kind == model.ExprConditional {
		if e.loaderNamedReadOpaque(reader, node.Left) {
			return true
		}
		if condition, known := loaderPureInteger(reader, node.Left); known {
			if condition != 0 {
				return e.loaderNamedReadOpaque(reader, node.Right)
			}
			return e.loaderNamedReadOpaque(reader, node.Third)
		}
		return e.loaderNamedReadOpaque(reader, node.Right) || e.loaderNamedReadOpaque(reader, node.Third)
	}
	for _, child := range expressionChildren(reader, node) {
		if e.loaderNamedReadOpaque(reader, child) {
			return true
		}
	}
	return false
}

func (e *Engine) replayLoaderNamedRead(functionName, method string, reader expr.Reader, args []model.ExprID, globalConstants, scopeConstants map[string]int) (namedReadStatus, bool) {
	store, node, status := e.loaderNamedReadTarget(functionName, method, reader, args)
	if status == namedReadInvalid {
		return status, true
	}
	if status == namedReadUnknown {
		targets, all, resources := e.loaderNamedReadSelectorEffects(functionName, reader, args)
		if resources {
			e.MarkLoaderResourcesUnknown()
		}
		if all {
			e.invalidateAllLoaderMutations(functionName, globalConstants)
			clear(scopeConstants)
		} else {
			for name := range targets {
				e.invalidateLoaderMutation(functionName, name, globalConstants)
				delete(scopeConstants, name)
			}
		}
		return status, false
	}
	if node.Kind == model.ExprArray {
		_, all, resources := e.loaderNamedReadSelectorEffects(functionName, reader, args)
		if all {
			if resources {
				e.MarkLoaderResourcesUnknown()
			}
			e.invalidateAllLoaderMutations(functionName, globalConstants)
			clear(scopeConstants)
			return namedReadUnknown, false
		}
		dimensions := e.loaderNamedReadDimensions(functionName, store, node)
		selectors := store.Args(node)
		rangeFault := false
		for index, selector := range selectors {
			fault, possible := e.replayNamedTargetSelector(functionName, store, selector, globalConstants, scopeConstants)
			if possible {
				return namedReadUnknown, false
			}
			if fault {
				return status, true
			}
			e.syncNamedTargetConstants(functionName, globalConstants, scopeConstants)
			minimum, maximum, known := e.loaderNamedReadSelectorRange(functionName, store, selector, scopeConstants)
			if known && index < len(dimensions) && dimensions[index] <= 0 && e.loaderNamedReadGuaranteedZeroIndex(functionName, store, node, index, minimum, maximum) {
				continue
			}
			if !known || index >= len(dimensions) || dimensions[index] <= 0 || minimum < 0 && maximum >= 0 || minimum < dimensions[index] && maximum >= dimensions[index] {
				for _, remaining := range selectors[index+1:] {
					targets, all := e.loaderMutationTargets(functionName, store, remaining)
					if e.loaderResourceMutationPossible(store, remaining) {
						e.MarkLoaderResourcesUnknown()
					}
					if all {
						e.invalidateAllLoaderMutations(functionName, globalConstants)
						clear(scopeConstants)
						break
					}
					for name := range targets {
						e.invalidateLoaderMutation(functionName, name, globalConstants)
						delete(scopeConstants, name)
					}
				}
				return namedReadUnknown, false
			}
			if maximum < 0 || minimum >= dimensions[index] {
				rangeFault = true
			}
		}
		if rangeFault {
			return namedReadInvalid, true
		}
	}
	return status, false
}
