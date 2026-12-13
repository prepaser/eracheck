package initial

import (
	"maps"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

func (e *Engine) applyLoaderNamedWrite(functionName, builtinName string, reader expr.Reader, args []model.ExprID, globalConstants, scopeConstants map[string]int) (outcome namedReadStatus) {
	outcome = namedReadValid
	if len(args) < 2 {
		return
	}
	target, ok := reader.Expr(args[0])
	if !ok || target.Kind != model.ExprString || target.FormattedDynamic() {
		e.invalidateAllLoaderMutations(functionName, globalConstants)
		return
	}
	targetSource := reader.Symbol(target.Symbol())
	targetStore := model.NewExprStore()
	targetID, parsed := model.ParseExpression(&targetStore, targetSource)
	if !parsed {
		e.invalidateAllLoaderMutations(functionName, globalConstants)
		return
	}
	targetNode, ok := targetStore.Node(targetID)
	if !ok || targetNode.Kind != model.ExprName && targetNode.Kind != model.ExprArray {
		e.invalidateAllLoaderMutations(functionName, globalConstants)
		return
	}
	rawName := targetStore.Symbol(targetNode.Symbol())
	if certainty, ok := e.host.(interface{ NamedVariableCertain(string, string) bool }); !ok || !certainty.NamedVariableCertain(functionName, rawName) {
		e.invalidateAllLoaderMutations(functionName, globalConstants)
		return
	}
	name := e.host.Policy().Variable(rawName)
	value := expr.EvaluateID(reader, args[1], scopeConstants, e.host.Policy().Variable, e.host.ResolveLoaderInteger)
	if !value.Known || value.Fault != "" {
		if targetNode.Kind == model.ExprArray {
			e.invalidateNamedTargetSelectors(functionName, &targetStore, targetNode, globalConstants)
		}
		e.invalidateLoaderMutation(functionName, name, globalConstants)
		return
	}
	rank := e.loaderNamedTargetRank(functionName, name)
	if targetNode.Kind == model.ExprArray && builtinName == "VARSETEX" && rank == 0 {
		e.invalidateAllLoaderMutations(functionName, globalConstants)
		return namedReadUnknown
	}
	if targetNode.Kind == model.ExprArray && !(builtinName == "VARSETEX" && rank == 1) {
		for _, selector := range targetStore.ExprArgs(targetNode) {
			if e.loaderResourceMutationPossible(&targetStore, selector) {
				e.MarkLoaderResourcesUnknown()
			}
			fault, possible := e.replayNamedTargetSelector(functionName, &targetStore, selector, globalConstants, scopeConstants)
			if fault {
				return namedReadInvalid
			}
			if possible {
				return namedReadUnknown
			}
		}
		e.syncNamedTargetConstants(functionName, globalConstants, scopeConstants)
	}
	var declaration model.ValueDeclaration
	var declared bool
	var local bool
	var scope ScopeView
	var arrayDeclaration bool
	if currentScope, exists := e.host.Scope(functionName); exists {
		if symbol, found := currentScope.Variable(name); found {
			local = true
			declaration = model.ValueDeclaration{
				Dimensions: symbol.Dimensions,
				String:     symbol.String, Character: symbol.Character,
				Ref: symbol.Ref, Constant: symbol.Constant,
				UnknownArray: symbol.UnknownArray,
			}
			declared = symbol.TypeKnown
			scope = currentScope
			arrayDeclaration = e.loaderLocalDeclarationIsArray(currentScope.Key, name, declaration)
		}
	}
	if !declared {
		if global, exists := e.host.Global(name); exists {
			declaration = model.ValueDeclaration{
				Dimensions: global.Dimensions,
				String:     global.String, Character: global.Character,
				Constant: global.Constant, UnknownArray: global.UnknownArray,
			}
			declared = global.Known
			arrayDeclaration = e.loaderGlobalDeclarationIsArray(name, declaration)
		} else if system, _, exists := contracts.SystemVariableDeclaration(name); exists {
			declaration, declared = system, true
			arrayDeclaration = len(system.Dimensions) != 0
		}
	}
	if !declared || declaration.String || declaration.Character || declaration.Constant || declaration.Ref {
		e.invalidateLoaderMutation(functionName, name, globalConstants)
		return
	}
	if targetNode.Kind == model.ExprArray && builtinName == "SETVAR" {
		status := e.loaderNamedArrayMutationStatus(functionName, &targetStore, targetNode, scopeConstants)
		if status != namedReadValid {
			if status == namedReadUnknown {
				e.invalidateLoaderMutation(functionName, name, globalConstants)
			}
			return status
		}
		arrayDeclaration = true
	}
	if local {
		if targetNode.Kind == model.ExprName && arrayDeclaration {
			e.invalidateLoaderMutation(functionName, name, globalConstants)
			return
		}
		if targetNode.Kind == model.ExprArray && (!arrayDeclaration || builtinName != "SETVAR" && e.loaderNamedWriteRangeUnknown(functionName, &targetStore, targetNode, declaration, scopeConstants)) {
			e.invalidateLoaderMutation(functionName, name, globalConstants)
			return
		}
		if targetNode.Kind == model.ExprArray && builtinName == "VARSETEX" {
			e.invalidateLoaderMutation(functionName, name, globalConstants)
			return
		}
		e.setLoaderTargetLocal(scope, &targetStore, targetNode, value.Value, scopeConstants, functionName, globalConstants)
		return
	}
	if targetNode.Kind == model.ExprName && arrayDeclaration {
		e.invalidateLoaderMutation(functionName, name, globalConstants)
		return
	}
	if targetNode.Kind == model.ExprArray && (!arrayDeclaration || builtinName != "SETVAR" && e.loaderNamedWriteRangeUnknown(functionName, &targetStore, targetNode, declaration, scopeConstants)) {
		e.invalidateLoaderMutation(functionName, name, globalConstants)
		return
	}
	if targetNode.Kind == model.ExprArray && builtinName == "VARSETEX" {
		e.invalidateLoaderMutation(functionName, name, globalConstants)
		return
	}
	if local {
		e.setLoaderTargetLocal(scope, &targetStore, targetNode, value.Value, scopeConstants, functionName, globalConstants)
		return
	}
	if global, exists := e.host.Global(name); exists {
		_ = global
	} else if _, _, exists := contracts.SystemVariableDeclaration(name); !exists {
		e.invalidateLoaderMutation(functionName, name, globalConstants)
		return
	}
	e.setLoaderTargetGlobal(&targetStore, targetNode, name, value.Value, globalConstants, functionName)
	return
}

func (e *Engine) replayNamedTargetSelector(functionName string, reader expr.Reader, id model.ExprID, globalConstants, scopeConstants map[string]int) (bool, bool) {
	mutationConstants := cloneInts(globalConstants)
	maps.Copy(mutationConstants, scopeConstants)
	var visit func(model.ExprID)
	loaderFaulted := false
	loaderPossibleFault := false
	invalidate := func(target model.ExprID) {
		if loaderFaulted {
			return
		}
		targets, all := e.loaderMutationTargets(functionName, reader, target)
		if all {
			e.invalidateAllLoaderMutations(functionName, globalConstants)
			clear(scopeConstants)
			return
		}
		for name := range targets {
			e.invalidateLoaderMutation(functionName, name, globalConstants)
			delete(scopeConstants, name)
		}
	}
	var replayValue func(model.ExprID) expr.Result
	replayVisits := 0
	sync := func() {
		clear(mutationConstants)
		maps.Copy(mutationConstants, globalConstants)
		maps.Copy(mutationConstants, scopeConstants)
	}
	uncertainAbort := func() {
		e.MarkLoaderResourcesUnknown()
		e.invalidateAllLoaderMutations(functionName, globalConstants)
		clear(scopeConstants)
		loaderFaulted, loaderPossibleFault = true, true
	}
	mutationAllowed := func(target model.ExprID) bool {
		node, ok := reader.Expr(target)
		if !ok {
			uncertainAbort()
			return false
		}
		if node.Kind != model.ExprName {
			return true
		}
		switch e.loaderNumericWritableStatus(functionName, reader.Symbol(node.Symbol())) {
		case namedReadInvalid:
			loaderFaulted = true
			return false
		case namedReadUnknown:
			uncertainAbort()
			return false
		default:
			return true
		}
	}
	arrayMutationAllowed := func(target model.ExprID) bool {
		node, ok := reader.Expr(target)
		if !ok || node.Kind != model.ExprArray {
			return ok
		}
		rawName := reader.Symbol(node.Symbol())
		if !e.loaderArrayMutationResolved(functionName, rawName) {
			uncertainAbort()
			return false
		}
		selectors := reader.ExprArgs(node)
		indices := make([]int, len(selectors))
		for i, selector := range selectors {
			value := replayValue(selector)
			if loaderFaulted {
				return false
			}
			if !value.Known || value.Fault != "" {
				uncertainAbort()
				return false
			}
			indices[i] = value.Value
		}
		switch e.loaderArrayMutationStatus(functionName, rawName, indices) {
		case namedReadInvalid:
			loaderFaulted = true
			return false
		case namedReadUnknown:
			uncertainAbort()
			return false
		default:
			return true
		}
	}
	visit = func(current model.ExprID) {
		if loaderFaulted {
			return
		}
		if replayVisits >= maxLoaderMutationVisits {
			uncertainAbort()
			return
		}
		replayVisits++
		node, ok := reader.Expr(current)
		if !ok {
			return
		}
		switch node.Kind {
		case model.ExprUnary:
			op := reader.Symbol(node.Symbol())
			if op == "++" || op == "--" || op == "++post" || op == "--post" {
				if !mutationAllowed(node.Left) || !arrayMutationAllowed(node.Left) {
					return
				}
				e.mutateLoaderTarget(functionName, reader, node.Left, strings.HasPrefix(op, "++"), globalConstants, scopeConstants)
				sync()
				return
			}
			visit(node.Left)
			if op == "-" {
				visit(node.Left)
			}
		case model.ExprBinary:
			op := reader.Symbol(node.Symbol())
			if contracts.BinaryFor(op).DivisorFirst {
				right := replayValue(node.Right)
				if loaderFaulted {
					return
				}
				if right.Fault != "" || (right.Known && right.Value == 0) {
					loaderFaulted = true
					return
				}
				if !right.Known {
					invalidate(node.Left)
					return
				}
				visit(node.Left)
				return
			}
			if contracts.BinaryFor(op).Lazy {
				left := replayValue(node.Left)
				if _, short := contracts.ShortCircuit(op, left.Value, left.Known); short {
					return
				}
				if !left.Known {
					invalidate(node.Right)
					return
				}
			} else {
				visit(node.Left)
			}
			visit(node.Right)
		case model.ExprConditional:
			condition := replayValue(node.Left)
			if !condition.Known {
				invalidate(node.Right)
				invalidate(node.Third)
				return
			}
			if condition.Value != 0 {
				visit(node.Right)
			} else {
				visit(node.Third)
			}
		case model.ExprCall:
			args := reader.ExprArgs(node)
			rawName := reader.Symbol(node.Symbol())
			name := e.host.Policy().Function(rawName)
			opaque := uncertainAbort
			if _, known := e.host.Policy().Runtime().Normalize(model.NameFunctions, rawName); !known {
				opaque()
				return
			}
			if loaderResourceBuiltin(name, len(args)) && !e.loaderBuiltinResolved(rawName) {
				opaque()
				return
			}
			if e.visitConditionalLoaderArguments(functionName, name, reader, args, replayValue, visit, invalidate, func() bool { return loaderFaulted }, func() { loaderFaulted = true }, opaque, func() { loaderFaulted = false }) {
				return
			}
			if e.visitLoaderNamedGetter(functionName, name, reader, args, globalConstants, scopeConstants, replayValue, visit, invalidate, func() bool { return loaderFaulted }, func() { loaderFaulted = true }, opaque) {
				sync()
				return
			}
			metadataRisk := e.loaderMetadataReevaluationRisk(functionName, name, reader, args)
			if metadataRisk {
				invalidate(current)
				return
			}
			if graphicsInvalidResourceID(name, reader, args) {
				visit(args[0])
				loaderFaulted = true
				return
			}
			if prefix, suffixStart, fault, handled := graphicsCreationWidthPlan(name, reader, args, e.additionalResourceState(name, reader, args)); handled {
				for _, index := range prefix {
					visit(args[index])
				}
				for index := suffixStart; index < len(args); index++ {
					invalidate(args[index])
				}
				if fault {
					loaderFaulted = true
				} else {
					e.updateAdditionalResourceState(name, reader, args)
				}
				return
			}
			if e.visitMultiResourceArguments(name, reader, args, visit, invalidate) {
				return
			}
			if _, guarded := additionalResourceGuardFor(name, len(args)); guarded {
				e.visitAdditionalResourceArguments(name, reader, args, visit, invalidate)
				if loaderFaulted {
					return
				}
				e.updateAdditionalResourceState(name, reader, args)
				return
			}
			if isGuardedLoaderResource(name) && len(args) > 0 {
				e.visitLoaderResourceArguments(functionName, name, reader, args, globalConstants, mutationConstants, replayValue, visit, invalidate, func() bool { return loaderFaulted }, func() { loaderFaulted = true }, opaque)
				if loaderFaulted {
					return
				}
				if name == "SETVAR" || name == "VARSETEX" {
					switch e.applyLoaderNamedWrite(functionName, name, reader, args, globalConstants, scopeConstants) {
					case namedReadInvalid:
						loaderFaulted = true
						return
					case namedReadUnknown:
						uncertainAbort()
						return
					}
				}
				e.updateLoaderResourceState(name, reader, args)
				if name != "DT_COLUMN_ADD" || !e.loaderExistingColumn(functionName, reader, args, mutationConstants) {
					e.updateAdditionalResourceState(name, reader, args)
				}
				return
			}
			patternIndex, hasPattern := loaderRegexPatternIndex(name, args)
			for _, index := range NativeLoaderArgumentOrder(name, len(args)) {
				if !hasPattern && index != 1 && loaderCallHasEagerLiteralFault(name, reader, args) {
					loaderFaulted = true
					break
				}
				if e.loaderReferenceSelectorIgnored(functionName, name, reader, args, index, mutationConstants) {
					continue
				}
				if loaderCallInputNeedsUnknown(name, reader, args, index) {
					invalidate(args[index])
					continue
				}
				if loaderCallInputMaySkip(name, reader, args, index) {
					if loaderCallInputDefinitelySkips(name, reader, args, index) {
						continue
					}
					invalidate(args[index])
					continue
				}
				if index == 0 && loaderReferenceBuiltin(name) {
					continue
				}
				visit(args[index])
				if hasPattern && index == patternIndex && loaderCallHasEagerLiteralFault(name, reader, args) {
					loaderFaulted = true
					break
				}
			}
			if loaderFaulted {
				return
			}
			if name == "SETVAR" || name == "VARSETEX" {
				switch e.applyLoaderNamedWrite(functionName, name, reader, args, globalConstants, scopeConstants) {
				case namedReadInvalid:
					loaderFaulted = true
					return
				case namedReadUnknown:
					uncertainAbort()
					return
				}
			}
			e.updateLoaderResourceState(name, reader, args)
			e.updateAdditionalResourceState(name, reader, args)
			e.applyLoaderOutputMutation(functionName, name, reader, args, globalConstants, mutationConstants)
			if name == "REGEXPMATCH" && len(args) == 4 {
				if target, ok := reader.Expr(args[2]); ok && (target.Kind == model.ExprName || target.Kind == model.ExprArray) {
					delete(scopeConstants, e.host.Policy().Variable(reader.Symbol(target.Symbol())))
				}
			}
		case model.ExprArray:
			for _, child := range reader.ExprArgs(node) {
				visit(child)
			}
		}
	}
	replayValue = func(current model.ExprID) expr.Result {
		if replayVisits >= maxLoaderMutationVisits {
			uncertainAbort()
			return expr.Result{}
		}
		replayVisits++
		if loaderFaulted {
			return expr.Result{}
		}
		node, ok := reader.Expr(current)
		if !ok {
			return expr.Result{}
		}
		eval := func(child model.ExprID) expr.Result { return replayValue(child) }
		switch node.Kind {
		case model.ExprInteger:
			return expr.EvaluateID(reader, current, mutationConstants, e.host.Policy().Variable, e.host.ResolveLoaderInteger)
		case model.ExprName:
			switch e.loaderNumericNameStatus(functionName, reader.Symbol(node.Symbol())) {
			case namedReadInvalid:
				loaderFaulted = true
				return expr.Result{Fault: "invalid numeric variable"}
			case namedReadUnknown:
				uncertainAbort()
				return expr.Result{}
			default:
				return expr.EvaluateID(reader, current, mutationConstants, e.host.Policy().Variable, e.host.ResolveLoaderInteger)
			}
		case model.ExprUnary:
			op := reader.Symbol(node.Symbol())
			if op == "++" || op == "--" || op == "++post" || op == "--post" {
				if !mutationAllowed(node.Left) {
					return expr.Result{Fault: "invalid mutation target"}
				}
				if !arrayMutationAllowed(node.Left) {
					return expr.Result{}
				}
				before := expr.EvaluateID(reader, node.Left, mutationConstants, e.host.Policy().Variable, e.host.ResolveLoaderInteger)
				e.mutateLoaderTarget(functionName, reader, node.Left, strings.HasPrefix(op, "++"), globalConstants, scopeConstants)
				sync()
				if !before.Known {
					return expr.Result{}
				}
				if strings.HasSuffix(op, "post") {
					return before
				}
				return expr.Result{Value: mutatedValue(before.Value, strings.HasPrefix(op, "++")), Known: true}
			}
			if op == "-" {
				_ = eval(node.Left)
				second := eval(node.Left)
				if !second.Known || second.Value == expr.MinInteger() {
					return expr.Result{}
				}
				return expr.Result{Value: -second.Value, Known: true}
			}
			child := eval(node.Left)
			if !child.Known {
				return child
			}
			switch op {
			case "+":
				return child
			case "!":
				return expr.Result{Value: expr.Bool(child.Value == 0), Known: true}
			case "~":
				return expr.Result{Value: ^child.Value, Known: true}
			default:
				return expr.EvaluateID(reader, current, mutationConstants, e.host.Policy().Variable, e.host.ResolveLoaderInteger)
			}
		case model.ExprBinary:
			op := reader.Symbol(node.Symbol())
			if contracts.BinaryFor(op).Lazy {
				left := eval(node.Left)
				if value, short := contracts.ShortCircuit(op, left.Value, left.Known); short {
					return expr.Result{Value: value, Known: true}
				}
				if !left.Known {
					invalidate(node.Right)
					return expr.Result{}
				}
				right := eval(node.Right)
				if !right.Known {
					return right
				}
				value, known := expr.Binary(op, left.Value, right.Value)
				return expr.Result{Value: value, Known: known}
			}
			if contracts.BinaryFor(op).DivisorFirst {
				right := eval(node.Right)
				if !right.Known || right.Fault != "" || right.Value == 0 {
					if right.Fault != "" || (right.Known && right.Value == 0) {
						loaderFaulted = true
					}
					if !right.Known {
						invalidate(node.Left)
					}
					return right
				}
				left := eval(node.Left)
				if !left.Known {
					return left
				}
				value, known := expr.Binary(op, left.Value, right.Value)
				return expr.Result{Value: value, Known: known}
			}
			left := eval(node.Left)
			if left.Fault != "" {
				return left
			}
			right := eval(node.Right)
			if !right.Known {
				return right
			}
			if !left.Known {
				if right.Fault != "" {
					return right
				}
				return expr.Result{}
			}
			value, known := expr.Binary(op, left.Value, right.Value)
			return expr.Result{Value: value, Known: known}
		case model.ExprConditional:
			condition := eval(node.Left)
			if !condition.Known {
				invalidate(node.Right)
				invalidate(node.Third)
				return condition
			}
			if condition.Value != 0 {
				return eval(node.Right)
			}
			return eval(node.Third)
		default:
			visit(current)
			return expr.Result{}
		}
	}
	visit(id)
	return loaderFaulted && !loaderPossibleFault, loaderPossibleFault
}

func (e *Engine) syncNamedTargetConstants(functionName string, globalConstants, scopeConstants map[string]int) {
	maps.Copy(scopeConstants, globalConstants)
	if scope, exists := e.host.Scope(functionName); exists {
		for name := range e.facts.localValues[scope.Key] {
			if current, known, exact, _ := e.facts.LocalValue(scope.Key, name); known && exact {
				scopeConstants[name] = current
			}
		}
	}
}

func (e *Engine) invalidateNamedTargetSelectors(functionName string, reader expr.Reader, node model.ExprNode, constants map[string]int) {
	for _, selector := range reader.ExprArgs(node) {
		if e.loaderResourceMutationPossible(reader, selector) {
			e.MarkLoaderResourcesUnknown()
		}
		targets, all := e.loaderMutationTargets(functionName, reader, selector)
		if all {
			e.invalidateAllLoaderMutations(functionName, constants)
			continue
		}
		for name := range targets {
			e.invalidateLoaderMutation(functionName, name, constants)
		}
	}
}

func (e *Engine) loaderNamedTargetRank(functionName, name string) int {
	if scope, exists := e.host.Scope(functionName); exists {
		if symbol, found := scope.Variable(name); found {
			return len(symbol.Dimensions)
		}
	}
	if symbol, found := e.host.Global(name); found {
		return len(symbol.Dimensions)
	}
	if declaration, _, found := contracts.SystemVariableDeclaration(name); found {
		return len(declaration.Dimensions)
	}
	return 0
}

func (e *Engine) loaderLocalDeclarationIsArray(key symbols.ScopeKey, name string, declaration model.ValueDeclaration) bool {
	for _, record := range e.locals {
		if record.Scope == key && record.Name == name {
			return record.Declaration.DimensionCount > 0 || record.Declaration.InitializerCount > 1 || declaration.UnknownArray
		}
	}
	return declaration.UnknownArray || len(declaration.Dimensions) > 1
}

func (e *Engine) loaderGlobalDeclarationIsArray(name string, declaration model.ValueDeclaration) bool {
	if record, ok := e.globals[name]; ok {
		return record.Declaration.DimensionCount > 0 || record.Declaration.InitializerCount > 1 || declaration.UnknownArray
	}
	return declaration.UnknownArray || len(declaration.Dimensions) > 1
}

func (e *Engine) loaderNamedWriteRangeUnknown(functionName string, reader expr.Reader, node model.ExprNode, declaration model.ValueDeclaration, constants map[string]int) bool {
	if declaration.UnknownArray || len(declaration.Dimensions) == 0 {
		return true
	}
	indices := reader.ExprArgs(node)
	if len(indices) != len(declaration.Dimensions) {
		return true
	}
	for index, id := range indices {
		value, known := e.loaderSelectorValue(functionName, reader, id, constants)
		if !known || value < 0 || declaration.Dimensions[index] <= 0 || value >= declaration.Dimensions[index] {
			return true
		}
	}
	return false
}

func (e *Engine) loaderSelectorValue(functionName string, reader expr.Reader, id model.ExprID, constants map[string]int) (int, bool) {
	result := expr.EvaluateID(reader, id, constants, e.host.Policy().Variable, e.host.ResolveLoaderInteger)
	if result.Known && result.Fault == "" {
		return result.Value, true
	}
	node, ok := reader.Expr(id)
	if !ok || node.Kind != model.ExprUnary {
		return 0, false
	}
	op := reader.Symbol(node.Symbol())
	if op != "++" && op != "--" && op != "++post" && op != "--post" {
		return 0, false
	}
	child, ok := reader.Expr(node.Left)
	if !ok || child.Kind != model.ExprName && child.Kind != model.ExprArray {
		return 0, false
	}
	name := e.host.Policy().Variable(reader.Symbol(child.Symbol()))
	var value int
	var known, exact bool
	if child.Kind == model.ExprArray {
		indices := reader.ExprArgs(child)
		if len(indices) != 1 {
			return 0, false
		}
		index := expr.EvaluateID(reader, indices[0], constants, e.host.Policy().Variable, e.host.ResolveLoaderInteger)
		if !index.Known || index.Fault != "" {
			return 0, false
		}
		value, known, exact, _ = e.InitialRuntimeArrayElement(functionName, name, index.Value)
		if index.Value == 0 && !exact {
			value, exact = constants[name]
			known = exact
		}
	} else {
		if scope, exists := e.host.Scope(functionName); exists {
			value, known, exact, _ = e.facts.LocalValue(scope.Key, name)
		}
		if !known {
			value, known, exact, _ = e.facts.GlobalValue(name)
		}
	}
	if !known || !exact {
		return 0, false
	}
	if strings.HasPrefix(op, "++") {
		if strings.HasSuffix(op, "post") {
			return value - 1, true
		}
		return value, true
	}
	if strings.HasSuffix(op, "post") {
		return value + 1, true
	}
	return value, true
}

func (e *Engine) setLoaderTargetLocal(scope ScopeView, reader expr.Reader, node model.ExprNode, value int, constants map[string]int, functionName string, globalConstants map[string]int) {
	name := e.host.Policy().Variable(reader.Symbol(node.Symbol()))
	if node.Kind == model.ExprName {
		if e.setLoaderZeroAlias(functionName, name, value, globalConstants, constants) {
			return
		}
		e.setLocalScalar(scope.Key, name, scalarFact{value: value, known: true, exact: true})
		constants[name] = value
		return
	}
	args := reader.ExprArgs(node)
	if len(args) != 1 {
		e.invalidateLoaderMutation(functionName, name, globalConstants)
		delete(constants, name)
		return
	}
	index, known := e.loaderSelectorValue(functionName, reader, args[0], constants)
	if !known || index < 0 {
		e.invalidateLoaderMutation(functionName, name, globalConstants)
		delete(constants, name)
		return
	}
	e.setLoaderArrayValue(scope.Key, name, index, value, true)
	if index == 0 {
		e.setLoaderZeroAlias(functionName, name, value, globalConstants, constants)
	}
}

func (e *Engine) setLoaderTargetGlobal(reader expr.Reader, node model.ExprNode, name string, value int, constants map[string]int, functionName string) {
	if node.Kind == model.ExprName {
		if e.setLoaderZeroAlias(functionName, name, value, constants, nil) {
			return
		}
		constants[name] = value
		e.facts.globalValues[name] = scalarFact{value: value, known: true, exact: true}
		return
	}
	args := reader.ExprArgs(node)
	if len(args) != 1 {
		e.invalidateLoaderMutation(functionName, name, constants)
		return
	}
	index, known := e.loaderSelectorValue(functionName, reader, args[0], constants)
	if !known || index < 0 {
		e.invalidateLoaderMutation(functionName, name, constants)
		return
	}
	e.setLoaderArrayValue(symbols.ScopeKey{}, name, index, value, false)
	if index == 0 {
		e.setLoaderZeroAlias(functionName, name, value, constants, nil)
	}
}

func (e *Engine) setLoaderArrayValue(scope symbols.ScopeKey, name string, index, value int, local bool) {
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
	fact.known[index] = true
	fact.values[index] = value
	delete(fact.faults, index)
	arrays[name] = fact
}
