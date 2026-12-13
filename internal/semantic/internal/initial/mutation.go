package initial

import (
	"maps"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
)

const maxLoaderMutationVisits = 256

func (e *Engine) invalidateAllLoaderMutations(functionName string, constants map[string]int) {
	scope, hasScope := e.host.Scope(functionName)
	for name, fact := range e.facts.globalValues {
		if fact.known && !e.globalConstant(name) {
			e.invalidateGlobalLoaderMutation(name, constants)
		}
	}
	for name := range e.facts.globalArrays {
		if !e.globalConstant(name) {
			e.invalidateGlobalLoaderMutation(name, constants)
		}
	}
	if hasScope {
		for name, fact := range e.facts.localValues[scope.Key] {
			if fact.known {
				e.invalidateLoaderMutation(functionName, name, constants)
			}
		}
		for name := range e.facts.localArrays[scope.Key] {
			e.invalidateLoaderMutation(functionName, name, constants)
		}
	}
	for name := range constants {
		spec, ok := contracts.SystemVariable(name)
		if ok && spec.Value == contracts.VariableInteger && !metadataSystemCompiletimeConstant(spec) && e.host.MetadataSystemVariable(name) {
			e.invalidateGlobalLoaderMutation(name, constants)
		}
	}
}

func (e *Engine) globalConstant(name string) bool {
	declaration, ok := e.host.Global(name)
	return ok && declaration.Constant
}

func (e *Engine) invalidateGlobalLoaderMutation(name string, constants map[string]int) {
	name = e.host.Policy().Variable(name)
	if e.globalConstant(name) {
		return
	}
	delete(constants, name)
	if fact, initialized := e.facts.globalValues[name]; initialized && fact.known {
		e.facts.globalValues[name] = scalarFact{known: true}
	} else {
		delete(e.facts.globalValues, name)
	}
	if _, initialized := e.facts.globalArrays[name]; initialized {
		e.facts.globalArrays[name] = arrayFact{unknown: true}
	}
	if e.host.MetadataSystemVariable(name) {
		e.facts.globalValues[name] = scalarFact{}
	}
}

func (e *Engine) ApplyLoaderExpressionMutation(functionName, source string, constants map[string]int) (map[string]int, bool, bool) {
	store, id, ok := e.cachedExpression(source)
	if !ok {
		e.MarkLoaderResourcesUnknown()
		if strings.Contains(source, `@"`) {
			e.invalidateAllLoaderMutations(functionName, constants)
		}
		return constants, false, true
	}
	return e.applyLoaderMutationIDStatus(functionName, store, id, constants)
}

func (e *Engine) applyLoaderMutationIDStatus(functionName string, store *model.ExprStore, id model.ExprID, constants map[string]int) (map[string]int, bool, bool) {
	e.loaderFaultReason = ""
	scope, hasScope := e.host.Scope(functionName)
	mutationConstants := cloneInts(constants)
	if hasScope {
		for name := range e.facts.localValues[scope.Key] {
			if value, known, exact, _ := e.facts.LocalValue(scope.Key, name); known && exact {
				mutationConstants[name] = value
			}
		}
	}
	syncMutationConstants := func() {
		clear(mutationConstants)
		maps.Copy(mutationConstants, constants)
		if hasScope {
			for name := range e.facts.localValues[scope.Key] {
				if value, known, exact, _ := e.facts.LocalValue(scope.Key, name); known && exact {
					mutationConstants[name] = value
				}
			}
		}
	}
	loaderFaulted := false
	invalidate := func(target model.ExprID) {
		if loaderFaulted {
			return
		}
		if e.loaderResourceMutationPossible(store, target) {
			e.MarkLoaderResourcesUnknown()
		}
		targets, all := e.loaderMutationTargets(functionName, store, target)
		if all {
			e.invalidateAllLoaderMutations(functionName, constants)
			syncMutationConstants()
			return
		}
		for name := range targets {
			e.invalidateLoaderMutation(functionName, name, constants)
			delete(mutationConstants, name)
		}
	}
	var visit func(model.ExprID)
	var replayValue func(model.ExprID) expr.Result
	loaderPossibleFault := false
	maybeAborted := false
	visits := 0
	exhausted := false
	uncertainAbort := func() {
		e.MarkLoaderResourcesUnknown()
		e.invalidateAllLoaderMutations(functionName, constants)
		syncMutationConstants()
		loaderFaulted = true
		loaderPossibleFault = true
	}
	possibleAbort := func() {
		walker := constructionWalker{engine: e, function: functionName, constants: constants}
		walker.widenRuntime(store, id)
		syncMutationConstants()
		loaderFaulted = true
		loaderPossibleFault = true
	}
	mutationAllowed := func(target model.ExprID) bool {
		node, ok := store.Node(target)
		if !ok {
			uncertainAbort()
			return false
		}
		if node.Kind != model.ExprName {
			return true
		}
		switch e.loaderNumericWritableStatus(functionName, store.Symbol(node.Symbol())) {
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
		node, ok := store.Node(target)
		if !ok || node.Kind != model.ExprArray {
			return ok
		}
		rawName := store.Symbol(node.Symbol())
		if !e.loaderArrayMutationResolved(functionName, rawName) {
			uncertainAbort()
			return false
		}
		selectors := store.ExprArgs(node)
		indices := make([]int, len(selectors))
		for i, selector := range selectors {
			value := replayValue(selector)
			if loaderFaulted {
				return false
			}
			if !value.Known || value.Fault != "" {
				name := e.host.Policy().Variable(rawName)
				e.invalidateLoaderMutation(functionName, name, constants)
				delete(mutationConstants, name)
				for _, remaining := range selectors[i+1:] {
					invalidate(remaining)
				}
				maybeAborted, loaderPossibleFault = true, true
				return false
			}
			indices[i] = value.Value
		}
		switch e.loaderArrayMutationStatus(functionName, rawName, indices) {
		case namedReadInvalid:
			loaderFaulted = true
			return false
		case namedReadUnknown:
			name := e.host.Policy().Variable(rawName)
			e.invalidateLoaderMutation(functionName, name, constants)
			delete(mutationConstants, name)
			maybeAborted, loaderPossibleFault = true, true
			return false
		default:
			return true
		}
	}
	visit = func(current model.ExprID) {
		if loaderFaulted {
			return
		}
		if maybeAborted {
			invalidate(current)
			return
		}
		if visits >= maxLoaderMutationVisits {
			exhausted = true
			return
		}
		visits++
		node, ok := store.Node(current)
		if !ok {
			return
		}
		if node.Kind == model.ExprUnary {
			op := store.Symbol(node.Symbol())
			if op == "++" || op == "--" || op == "++post" || op == "--post" {
				if !mutationAllowed(node.Left) || !arrayMutationAllowed(node.Left) {
					return
				}
				e.mutateLoaderTarget(functionName, store, node.Left, strings.HasPrefix(op, "++"), constants, mutationConstants)
				syncMutationConstants()
				return
			}
			visit(node.Left)
			if op == "-" {
				visit(node.Left)
			}
			return
		}
		switch node.Kind {
		case model.ExprString:
			if !node.FormattedDynamic() {
				return
			}
			if node.FormattedSource() == 0 {
				e.MarkLoaderResourcesUnknown()
				e.invalidateAllLoaderMutations(functionName, constants)
				syncMutationConstants()
				return
			}
			expressions, complete := FormattedExpressions(store.Symbol(node.FormattedSource()), e.host.Policy().Runtime())
			if !complete {
				e.MarkLoaderResourcesUnknown()
				e.invalidateAllLoaderMutations(functionName, constants)
				syncMutationConstants()
				return
			}
			for _, expression := range expressions {
				formattedStore, formattedID, parsed := e.cachedExpression(expression)
				if !parsed {
					e.MarkLoaderResourcesUnknown()
					e.invalidateAllLoaderMutations(functionName, constants)
					syncMutationConstants()
					return
				}
				if e.loaderResourceMutationPossible(formattedStore, formattedID) {
					e.MarkLoaderResourcesUnknown()
				}
				targets, all := e.loaderMutationTargets(functionName, formattedStore, formattedID)
				if all {
					e.invalidateAllLoaderMutations(functionName, constants)
					syncMutationConstants()
					return
				}
				for name := range targets {
					e.invalidateLoaderMutation(functionName, name, constants)
				}
			}
			syncMutationConstants()
			return
		case model.ExprBinary:
			op := store.Symbol(node.Symbol())
			if contracts.BinaryFor(op).DivisorFirst {
				right := replayValue(node.Right)
				if loaderFaulted {
					return
				}
				if right.Fault != "" || (right.Known && right.Value == 0) {
					loaderFaulted = true
					e.loaderFaultReason = right.Fault
					if e.loaderFaultReason == "" {
						e.loaderFaultReason = "division or remainder by zero"
					}
					return
				}
				if !right.Known {
					invalidate(node.Left)
					possibleAbort()
					return
				}
				left := replayValue(node.Left)
				if !loaderFaulted && right.Value == -1 {
					if left.Known && left.Value == expr.MinInteger() {
						loaderFaulted = true
						e.loaderFaultReason = "integer division or remainder overflow"
					} else if !left.Known {
						possibleAbort()
					}
				}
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
			args := store.ExprArgs(node)
			rawName := store.Symbol(node.Symbol())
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
			if loaderNumericDomainCall(name, len(args)) && e.loaderBuiltinResolved(rawName) {
				values := make([]expr.Result, len(args))
				for i, arg := range args {
					values[i] = replayValue(arg)
					if loaderFaulted {
						return
					}
				}
				switch loaderNumericDomain(name, values) {
				case 1:
					loaderFaulted = true
				case 2:
					possibleAbort()
				}
				return
			}
			priorPossibleFault := loaderPossibleFault
			priorFaultReason := e.loaderFaultReason
			if e.visitConditionalLoaderArguments(functionName, name, store, args, replayValue, visit, invalidate, func() bool { return loaderFaulted }, func() { loaderFaulted = true }, opaque, func() {
				loaderFaulted, loaderPossibleFault, e.loaderFaultReason = false, priorPossibleFault, priorFaultReason
			}) {
				return
			}
			if e.visitLoaderNamedGetter(functionName, name, store, args, constants, mutationConstants, replayValue, visit, invalidate, func() bool { return loaderFaulted }, func() { loaderFaulted = true }, opaque) {
				syncMutationConstants()
				return
			}
			metadataRisk := e.loaderMetadataReevaluationRisk(functionName, name, store, args)
			if metadataRisk {
				invalidate(current)
				return
			}
			if graphicsInvalidResourceID(name, store, args) {
				visit(args[0])
				loaderFaulted = true
				return
			}
			if prefix, suffixStart, fault, handled := graphicsCreationWidthPlan(name, store, args, e.additionalResourceState(name, store, args)); handled {
				for _, index := range prefix {
					visit(args[index])
				}
				for index := suffixStart; index < len(args); index++ {
					invalidate(args[index])
				}
				if fault {
					loaderFaulted = true
				} else {
					e.updateAdditionalResourceState(name, store, args)
				}
				return
			}
			if e.visitMultiResourceArguments(name, store, args, visit, invalidate) {
				break
			}
			if _, guarded := additionalResourceGuardFor(name, len(args)); guarded {
				e.visitAdditionalResourceArguments(name, store, args, visit, invalidate)
				if loaderFaulted {
					return
				}
				e.updateAdditionalResourceState(name, store, args)
				e.applyLoaderOutputMutation(functionName, name, store, args, constants, mutationConstants)
				break
			}
			if isGuardedLoaderResource(name) && len(args) > 0 {
				e.visitLoaderResourceArguments(functionName, name, store, args, constants, mutationConstants, replayValue, visit, invalidate, func() bool { return loaderFaulted }, func() { loaderFaulted = true }, opaque)
				if loaderFaulted {
					return
				}
				if name == "SETVAR" || name == "VARSETEX" {
					switch e.applyLoaderNamedWrite(functionName, name, store, args, constants, mutationConstants) {
					case namedReadInvalid:
						loaderFaulted = true
						return
					case namedReadUnknown:
						maybeAborted, loaderPossibleFault = true, true
						return
					}
				}
				e.updateLoaderResourceState(name, store, args)
				if name != "DT_COLUMN_ADD" || !e.loaderExistingColumn(functionName, store, args, mutationConstants) {
					e.updateAdditionalResourceState(name, store, args)
				}
				break
			}
			order := NativeLoaderResourceOrder(name, len(args), e.loaderResourceState(name, store, args))
			patternIndex, hasPattern := loaderRegexPatternIndex(name, args)
			for _, index := range order {
				if !hasPattern && index != 1 && loaderCallHasEagerLiteralFault(name, store, args) {
					loaderFaulted = true
					break
				}
				if index >= 0 && index < len(args) {
					if loaderCallInputNeedsUnknown(name, store, args, index) {
						targets, all := e.loaderMutationTargets(functionName, store, args[index])
						if all || len(targets) != 0 || e.loaderResourceMutationPossible(store, args[index]) {
							invalidate(args[index])
						} else {
							visit(args[index])
						}
						continue
					}
					if loaderCallInputMaySkip(name, store, args, index) {
						if loaderCallInputDefinitelySkips(name, store, args, index) {
							continue
						}
						invalidate(args[index])
						continue
					}
					if e.loaderReferenceSelectorUnknown(functionName, name, store, args, index, mutationConstants) {
						invalidate(args[index])
						continue
					}
					if e.loaderReferenceSelectorIgnored(functionName, name, store, args, index, mutationConstants) {
						continue
					}
					if index == 0 && loaderReferenceBuiltin(name) {
						continue
					}
					visit(args[index])
					if hasPattern && index == patternIndex && loaderCallHasEagerLiteralFault(name, store, args) {
						loaderFaulted = true
						break
					}
				}
			}
			if loaderFaulted {
				return
			}
			if spec, known := contracts.BuiltinView(name); known && (spec.Effect == contracts.BuiltinPure || name == "RAND") && e.loaderBuiltinResolved(rawName) && !loaderPureCallCompletes(name, store, args) {
				possibleAbort()
				return
			}
			if name == "SETVAR" || name == "VARSETEX" {
				switch e.applyLoaderNamedWrite(functionName, name, store, args, constants, mutationConstants) {
				case namedReadInvalid:
					loaderFaulted = true
					return
				case namedReadUnknown:
					maybeAborted, loaderPossibleFault = true, true
					return
				}
			}
			e.updateLoaderResourceState(name, store, args)
			e.updateAdditionalResourceState(name, store, args)
			e.applyLoaderOutputMutation(functionName, name, store, args, constants, mutationConstants)
		case model.ExprArray:
			for _, child := range store.ExprArgs(node) {
				visit(child)
			}
		}
	}
	replayValue = func(current model.ExprID) expr.Result {
		if visits >= maxLoaderMutationVisits {
			exhausted = true
			return expr.Result{}
		}
		visits++
		if loaderFaulted {
			return expr.Result{}
		}
		if maybeAborted {
			invalidate(current)
			return expr.Result{}
		}
		node, ok := store.Node(current)
		if !ok {
			return expr.Result{}
		}
		eval := func(child model.ExprID) expr.Result { return replayValue(child) }
		switch node.Kind {
		case model.ExprInteger:
			return expr.EvaluateID(store, current, mutationConstants, e.host.Policy().Variable, e.host.ResolveLoaderInteger)
		case model.ExprName:
			switch e.loaderNumericNameStatus(functionName, store.Symbol(node.Symbol())) {
			case namedReadInvalid:
				loaderFaulted = true
				return expr.Result{Fault: "invalid numeric variable"}
			case namedReadUnknown:
				uncertainAbort()
				return expr.Result{}
			default:
				return expr.EvaluateID(store, current, mutationConstants, e.host.Policy().Variable, e.host.ResolveLoaderInteger)
			}
		case model.ExprUnary:
			op := store.Symbol(node.Symbol())
			if op == "++" || op == "--" || op == "++post" || op == "--post" {
				if !mutationAllowed(node.Left) {
					return expr.Result{Fault: "invalid mutation target"}
				}
				if !arrayMutationAllowed(node.Left) {
					return expr.Result{}
				}
				before := expr.EvaluateID(store, node.Left, mutationConstants, e.host.Policy().Variable, e.host.ResolveLoaderInteger)
				if child, childOK := store.Node(node.Left); childOK && child.Kind == model.ExprArray {
					args := store.ExprArgs(child)
					if len(args) == 1 {
						if index, ok := e.loaderSelectorValue(functionName, store, args[0], mutationConstants); ok {
							value, known, exact, fault := e.InitialRuntimeArrayElement(functionName, store.Symbol(child.Symbol()), index)
							if index == 0 && !exact {
								value, exact = mutationConstants[e.host.Policy().Variable(store.Symbol(child.Symbol()))]
								known = exact
							}
							before = expr.Result{Value: value, Known: known && exact, Fault: fault}
						}
					}
				}
				e.mutateLoaderTarget(functionName, store, node.Left, strings.HasPrefix(op, "++"), constants, mutationConstants)
				syncMutationConstants()
				if !before.Known {
					return expr.Result{}
				}
				if strings.HasSuffix(op, "post") {
					return before
				}
				return expr.Result{Value: mutatedValue(before.Value, strings.HasPrefix(op, "++")), Known: true}
			}
			if op == "-" {
				first := eval(node.Left)
				second := eval(node.Left)
				if !second.Known {
					return second
				}
				if second.Value == expr.MinInteger() {
					return expr.Result{}
				}
				return expr.Result{Value: -second.Value, Known: true, Fault: first.Fault}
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
				return expr.EvaluateID(store, current, mutationConstants, e.host.Policy().Variable, e.host.ResolveLoaderInteger)
			}
		case model.ExprBinary:
			op := store.Symbol(node.Symbol())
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
				return expr.Result{Value: value, Known: known, Fault: right.Fault}
			}
			if contracts.BinaryFor(op).DivisorFirst {
				right := eval(node.Right)
				if right.Fault != "" || (right.Known && right.Value == 0) {
					loaderFaulted = true
					e.loaderFaultReason = right.Fault
					if e.loaderFaultReason == "" {
						e.loaderFaultReason = "division or remainder by zero"
					}
					return right
				}
				if !right.Known {
					invalidate(node.Left)
					possibleAbort()
					return right
				}
				left := eval(node.Left)
				if !left.Known {
					if right.Value == -1 && !loaderFaulted {
						possibleAbort()
					}
					return left
				}
				if right.Value == -1 && left.Value == expr.MinInteger() {
					loaderFaulted = true
					e.loaderFaultReason = "integer division or remainder overflow"
					return expr.Result{Fault: "integer division or remainder overflow"}
				}
				value, known := expr.Binary(op, left.Value, right.Value)
				return expr.Result{Value: value, Known: known, Fault: left.Fault}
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
			return expr.Result{Value: value, Known: known, Fault: right.Fault}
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
	if exhausted {
		loaderPossibleFault = true
		walker := constructionWalker{engine: e, function: functionName, constants: constants}
		walker.widenRuntime(store, id)
		if e.loaderResourceMutationPossible(store, id) {
			e.MarkLoaderResourcesUnknown()
		}
		targets, all := e.loaderMutationTargets(functionName, store, id)
		if all {
			e.invalidateAllLoaderMutations(functionName, constants)
			return constants, loaderFaulted && !loaderPossibleFault, loaderPossibleFault
		}
		for name := range targets {
			values, arrays := e.facts.globalValues, e.facts.globalArrays
			if hasScope {
				if _, local := scope.Variable(name); local {
					values, arrays = e.facts.localValues[scope.Key], e.facts.localArrays[scope.Key]
				}
			}
			fact, initialized := values[name]
			_, array := arrays[name]
			e.invalidateLoaderMutation(functionName, name, constants)
			if initialized && fact.known {
				values[name] = scalarFact{known: true}
			}
			if array {
				arrays[name] = arrayFact{unknown: true}
			}
		}
	}
	return constants, loaderFaulted && !loaderPossibleFault, loaderPossibleFault
}
