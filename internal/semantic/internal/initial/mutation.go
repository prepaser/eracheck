package initial

import (
	"maps"
	"math"
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
	"github.com/prepaser/eracheck/internal/semantic/internal/literal"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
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

func (e *Engine) applyLoaderOutputMutation(functionName, name string, reader expr.Reader, args []model.ExprID, constants, mutationConstants map[string]int) {
	if name == "DT_SELECT" {
		if e.additionalResourceState(name, reader, args) == loaderResourceAbsent {
			return
		}
		if len(args) == 4 {
			if node, ok := reader.Expr(args[3]); ok && (node.Kind == model.ExprName || node.Kind == model.ExprArray) {
				target := e.host.Policy().Variable(reader.Symbol(node.Symbol()))
				e.invalidateLoaderMutation(functionName, target, constants)
				delete(mutationConstants, target)
			}
			return
		}
		e.invalidateGlobalLoaderMutation("RESULT", constants)
		delete(mutationConstants, "RESULT")
		return
	}
	var target string
	if name == "REGEXPMATCH" && len(args) == 4 {
		node, ok := reader.Expr(args[2])
		if ok && (node.Kind == model.ExprName || node.Kind == model.ExprArray) {
			target = e.host.Policy().Variable(reader.Symbol(node.Symbol()))
		}
	}
	if target != "" {
		e.invalidateLoaderMutation(functionName, target, constants)
		delete(mutationConstants, target)
	}
	if name != "MAP_GETKEYS" || e.additionalResourceState(name, reader, args) == loaderResourceAbsent {
		return
	}
	if len(args) != 2 && len(args) != 3 {
		return
	}
	flag := 1
	if len(args) == 2 {
		result := expr.EvaluateID(reader, args[1], constants, e.host.Policy().Variable, e.host.ResolveLoaderInteger)
		if !result.Known || result.Fault != "" {
			e.invalidateGlobalLoaderMutation("RESULT", constants)
			delete(mutationConstants, "RESULT")
			return
		}
		flag = result.Value
	} else if len(args) == 3 {
		result := expr.EvaluateID(reader, args[2], constants, e.host.Policy().Variable, e.host.ResolveLoaderInteger)
		if !result.Known || result.Fault != "" {
			e.invalidateGlobalLoaderMutation("RESULT", constants)
			delete(mutationConstants, "RESULT")
			return
		}
		flag = result.Value
	}
	if flag != 0 {
		e.invalidateGlobalLoaderMutation("RESULT", constants)
		delete(mutationConstants, "RESULT")
	}
}

func isGuardedLoaderResource(name string) bool {
	switch name {
	case "XML_GET", "XML_GET_BYNAME", "XML_REPLACE", "XML_REPLACE_BYNAME", "XML_SET", "XML_SET_BYNAME", "XML_ADDNODE", "XML_ADDNODE_BYNAME", "XML_REMOVENODE", "XML_REMOVENODE_BYNAME", "XML_ADDATTRIBUTE", "XML_ADDATTRIBUTE_BYNAME", "XML_REMOVEATTRIBUTE", "XML_REMOVEATTRIBUTE_BYNAME", "DT_CELL_GET", "DT_CELL_GETS", "DT_CELL_ISNULL", "DT_COLUMN_ADD", "DT_TOXML":
		return true
	default:
		return false
	}
}

func graphicsInvalidResourceID(name string, reader expr.Reader, args []model.ExprID) bool {
	if len(name) < 2 || name[0] != 'G' || len(args) == 0 {
		return false
	}
	if _, ok := additionalResourceGuardFor(name, len(args)); !ok {
		if _, ok := multiResourceArgumentPlanFor(name); !ok {
			return false
		}
	}
	id, known := literalInteger(reader, args[0])
	return known && (id < 0 || id > int64(1<<31-1))
}

func graphicsCreationWidthPlan(name string, reader expr.Reader, args []model.ExprID, state loaderResourceState) ([]int, int, bool, bool) {
	if name != "GCREATE" || len(args) < 3 || state != loaderResourceAbsent {
		return nil, 0, false, false
	}
	width, known := literalInteger(reader, args[1])
	if !known {
		return []int{0, 1}, 2, false, true
	}
	if width < -(int64(1)<<31) || width > int64(1<<31-1) {
		return []int{0, 1}, len(args), true, true
	}
	if width <= 0 || width > maxGraphicsImageSize {
		return []int{0, 1, 2}, len(args), true, true
	}
	return nil, 0, false, false
}

func (e *Engine) visitAdditionalResourceArguments(name string, reader expr.Reader, args []model.ExprID, visit func(model.ExprID), invalidate func(model.ExprID)) {
	state := e.additionalResourceState(name, reader, args)
	order, prefix, ok := additionalResourceGuardOrder(name, len(args), state)
	if !ok || len(order) == 0 {
		return
	}
	if state == loaderResourceAbsent {
		for _, index := range prefix {
			visit(args[index])
		}
		return
	}
	if state == loaderResourceUnknown {
		visit(args[0])
		for _, index := range order {
			if index != 0 {
				invalidate(args[index])
			}
		}
		return
	}
	if name == "MAP_GETKEYS" {
		visit(args[0])
		if len(args) == 3 {
			visit(args[2])
		} else if len(args) > 1 {
			visit(args[1])
		}
		return
	}
	if strings.HasPrefix(name, "G") && !isGraphicsCreation(name) {
		visit(args[0])
		for index := 1; index < len(args); index++ {
			invalidate(args[index])
		}
		return
	}
	switch name {
	case "DT_COLUMN_NAMES":
		visit(args[0])
		return
	case "DT_SELECT":
		for index := 0; index < len(args) && index < 3; index++ {
			visit(args[index])
		}
		return
	case "DT_ROW_REMOVE":
		visit(args[0])
		if len(args) == 3 {
			visit(args[2])
		} else if len(args) > 1 {
			visit(args[1])
		}
		return
	case "DT_ROW_ADD":
		visit(args[0])
		for index := 1; index < len(args); index++ {
			invalidate(args[index])
		}
		return
	case "DT_ROW_SET":
		for index := 0; index < len(args) && index < 2; index++ {
			visit(args[index])
		}
		if e.dtTableShapeState(reader, args) == loaderResourcePresent {
			return
		}
		for index := 2; index < len(args); index++ {
			invalidate(args[index])
		}
		return
	}
	if name == "DT_CELL_SET" && e.dtTableShapeState(reader, args) == loaderResourcePresent {
		for _, index := range order {
			if index != 3 {
				visit(args[index])
			}
		}
		return
	}
	if name == "DT_CELL_SET" {
		for _, index := range order {
			if index == 3 {
				invalidate(args[index])
			} else {
				visit(args[index])
			}
		}
		return
	}
	for _, index := range order {
		visit(args[index])
	}
}

func (e *Engine) visitLoaderResourceArguments(functionName, name string, reader expr.Reader, args []model.ExprID, constants, mutationConstants map[string]int, number func(model.ExprID) expr.Result, visit, invalidate func(model.ExprID), faulted func() bool, fail, opaque func()) {
	probeOrder := NativeLoaderArgumentOrder(name, len(args))
	evaluated := make(map[int]bool, len(probeOrder))
	keyPosition := -1
	for index, argument := range probeOrder {
		if argument == 0 {
			keyPosition = index
			break
		}
		if e.loaderReferenceSelectorIgnored(functionName, name, reader, args, argument, mutationConstants) {
			evaluated[argument] = true
			continue
		}
		if e.loaderReferenceSelectorUnknown(functionName, name, reader, args, argument, mutationConstants) {
			invalidate(args[argument])
			evaluated[argument] = true
			continue
		}
		visit(args[argument])
		evaluated[argument] = true
		if faulted() {
			return
		}
		if strings.HasPrefix(name, "XML_REPLACE") && (len(args) == 2 && argument == 1 || len(args) >= 3 && argument == 2) {
			payload, known := e.loaderPureStringValue(functionName, reader, args[argument], mutationConstants)
			if known && literal.XMLDocumentInvalid(payload) {
				fail()
				return
			}
			if !known || !literal.XMLDocumentValid(payload) {
				for _, next := range probeOrder[index+1:] {
					invalidate(args[next])
				}
				opaque()
				return
			}
		}
	}
	if keyPosition < 0 {
		for _, argument := range probeOrder {
			visit(args[argument])
		}
		return
	}
	visit(args[0])
	if faulted() {
		return
	}
	evaluated[0] = true
	state := e.loaderResourceState(name, reader, args)
	if state == loaderResourceUnknown && xmlInlineResourceName(name, len(args)) && e.loaderArgumentString(functionName, reader, args[0]) {
		if document, known := e.loaderPureStringValue(functionName, reader, args[0], mutationConstants); known && literal.XMLDocumentValid(document) {
			state = loaderResourcePresent
		}
	}
	order := NativeLoaderResourceOrder(name, len(args), state)
	if state == loaderResourceUnknown {
		for _, index := range order {
			if !evaluated[index] && !e.loaderReferenceSelectorIgnored(functionName, name, reader, args, index, mutationConstants) {
				if e.loaderReferenceSelectorUnknown(functionName, name, reader, args, index, mutationConstants) {
					invalidate(args[index])
					continue
				}
				invalidate(args[index])
			}
		}
		if name == "DT_COLUMN_ADD" && e.loaderColumnAddMayAbort(functionName, reader, args, mutationConstants, true) {
			opaque()
		}
		return
	}
	if name == "DT_COLUMN_ADD" && state == loaderResourcePresent && len(args) > 1 {
		visit(args[1])
		if faulted() {
			return
		}
		table, tableOK := reader.Expr(args[0])
		known, present := false, false
		columnName, columnKnown := e.loaderPureStringValue(functionName, reader, args[1], mutationConstants)
		if tableOK && columnKnown && table.Kind == model.ExprString && !table.FormattedDynamic() {
			present, known = e.LoaderColumnPresence(reader.Symbol(table.Symbol()), columnName)
		}
		if !known {
			for _, arg := range args[2:] {
				invalidate(arg)
			}
			if e.loaderColumnAddMayAbort(functionName, reader, args, mutationConstants, false) {
				opaque()
			}
			return
		}
		if present || len(args) < 3 {
			return
		}
		valid, typeKnown := false, false
		if e.loaderArgumentString(functionName, reader, args[2]) {
			value, ok := e.loaderStringExpression(functionName, reader, args[2], number, visit, faulted, fail, opaque)
			valid, typeKnown = expr.DataTableColumnTypeValid(value), ok
		} else {
			value := number(args[2])
			valid, typeKnown = expr.DataTableColumnNumberValid(value.Value), value.Known && value.Fault == ""
		}
		if faulted() {
			return
		}
		if typeKnown && !valid {
			fail()
			return
		}
		if !typeKnown {
			for _, arg := range args[3:] {
				invalidate(arg)
			}
			opaque()
			return
		}
		for _, arg := range args[3:] {
			visit(arg)
		}
		return
	}
	if xmlLoaderHasPath(name, len(args)) {
		selection, known := xmlLoaderPathSelection(name, reader, args)
		if !known || selection == literal.XMLSelectionEmpty && xmlPathEmptySkips(name) {
			pathSeen := false
			for _, index := range order {
				if !evaluated[index] {
					if e.loaderReferenceSelectorUnknown(functionName, name, reader, args, index, mutationConstants) {
						invalidate(args[index])
					} else if e.loaderReferenceSelectorIgnored(functionName, name, reader, args, index, mutationConstants) {
						// The runtime consumes the array identity without evaluating its selector.
					} else if pathSeen {
						invalidate(args[index])
					} else {
						visit(args[index])
					}
				}
				if index == 1 {
					pathSeen = true
					if selection == literal.XMLSelectionEmpty && xmlPathEmptySkips(name) {
						return
					}
				}
			}
			return
		}
	}
	for _, index := range order {
		if !evaluated[index] && !e.loaderReferenceSelectorIgnored(functionName, name, reader, args, index, mutationConstants) {
			if e.loaderReferenceSelectorUnknown(functionName, name, reader, args, index, mutationConstants) {
				invalidate(args[index])
				continue
			}
			visit(args[index])
		}
	}
}

func (e *Engine) loaderColumnAddMayAbort(functionName string, reader expr.Reader, args []model.ExprID, constants map[string]int, includeColumn bool) bool {
	start := 2
	if includeColumn {
		start = 1
	}
	for _, arg := range args[start:] {
		if e.loaderArgumentMayAbort(functionName, reader, arg) {
			return true
		}
	}
	if len(args) < 3 {
		return false
	}
	if e.loaderArgumentString(functionName, reader, args[2]) {
		value, known := e.loaderPureStringValue(functionName, reader, args[2], constants)
		return !known || !expr.DataTableColumnTypeValid(value)
	}
	value := expr.EvaluateID(reader, args[2], constants, e.host.Policy().Variable, e.host.ResolveLoaderInteger)
	return !value.Known || value.Fault != "" || !expr.DataTableColumnNumberValid(value.Value)
}

func xmlLoaderPathSelection(name string, reader expr.Reader, args []model.ExprID) (literal.XMLSelection, bool) {
	if len(args) < 2 || !strings.HasPrefix(name, "XML_") || strings.HasSuffix(name, "_BYNAME") || name == "XML_REPLACE" && len(args) == 2 {
		return literal.XMLSelectionUnknown, false
	}
	document, documentOK := reader.Expr(args[0])
	path, pathOK := reader.Expr(args[1])
	if !documentOK || !pathOK || document.Kind != model.ExprString || path.Kind != model.ExprString {
		return literal.XMLSelectionUnknown, false
	}
	if document.FormattedDynamic() || path.FormattedDynamic() {
		return literal.XMLSelectionUnknown, false
	}
	documentText := reader.Symbol(document.Symbol())
	if !literal.XMLDocumentValid(documentText) {
		return literal.XMLSelectionUnknown, false
	}
	selection := literal.XMLPathSelection(documentText, reader.Symbol(path.Symbol()))
	return selection, selection != literal.XMLSelectionUnknown
}

func xmlLoaderHasPath(name string, count int) bool {
	if name == "XML_REPLACE" && count == 2 {
		return false
	}
	return strings.HasPrefix(name, "XML_")
}

func xmlPathEmptySkips(name string) bool {
	switch name {
	case "XML_REPLACE", "XML_REPLACE_BYNAME", "XML_ADDNODE", "XML_ADDNODE_BYNAME",
		"XML_ADDATTRIBUTE", "XML_ADDATTRIBUTE_BYNAME", "XML_REMOVENODE", "XML_REMOVENODE_BYNAME",
		"XML_REMOVEATTRIBUTE", "XML_REMOVEATTRIBUTE_BYNAME":
		return true
	default:
		return false
	}
}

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

func (e *Engine) loaderResourceMutationPossible(reader expr.Reader, id model.ExprID) bool {
	node, ok := reader.Expr(id)
	if !ok {
		return true
	}
	if node.Kind == model.ExprString && node.FormattedDynamic() {
		return true
	}
	if node.Kind == model.ExprCall {
		raw := reader.Symbol(node.Symbol())
		name, known := e.host.Policy().Runtime().Normalize(model.NameFunctions, raw)
		if !known {
			return true
		}
		if name == "GETVAR" || name == "GETVARS" {
			_, all, resources := e.loaderNamedReadEffects("", reader, id)
			if all || resources {
				return true
			}
		}
		switch name {
		case "XML_DOCUMENT", "XML_RELEASE", "DT_CREATE", "DT_RELEASE", "DT_FROMXML",
			"MAP_CREATE", "MAP_RELEASE", "GCREATE", "GCREATEFROMFILE", "GLOAD", "GDISPOSE",
			"DT_COLUMN_ADD", "DT_COLUMN_REMOVE", "DT_ROW_ADD", "DT_ROW_REMOVE", "DT_ROW_SET", "DT_CLEAR":
			return true
		}
	}
	for _, child := range expressionChildren(reader, node) {
		if e.loaderResourceMutationPossible(reader, child) {
			return true
		}
	}
	return false
}

func (e *Engine) loaderResourceState(name string, reader expr.Reader, args []model.ExprID) loaderResourceState {
	if len(args) > 0 {
		if node, ok := reader.Expr(args[0]); ok && xmlInlineResourceName(name, len(args)) && node.Kind == model.ExprString {
			if node.FormattedDynamic() {
				return loaderResourceUnknown
			}
			if literal.XMLDocumentValid(reader.Symbol(node.Symbol())) {
				return loaderResourcePresent
			}
			return loaderResourceUnknown
		}
	}
	key, ok := loaderResourceKey(name, reader, args)
	if !ok {
		return loaderResourceUnknown
	}
	if state, exists := e.loaderResources[key]; exists {
		if state == loaderResourceAbsent && !e.loaderResourcesOrderUnknown {
			return state
		}
		if e.loaderResourcesUnknown {
			return loaderResourceUnknown
		}
		return state
	}
	if e.loaderResourcesUnknown {
		return loaderResourceUnknown
	}
	return loaderResourceAbsent
}

func (e *Engine) additionalResourceState(name string, reader expr.Reader, args []model.ExprID) loaderResourceState {
	key, ok := additionalResourceGuardKey(name, reader, args)
	if !ok {
		return loaderResourceUnknown
	}
	if state, exists := e.loaderResources[key]; exists {
		if state == loaderResourceAbsent && !e.loaderResourcesOrderUnknown {
			return state
		}
		if e.loaderResourcesUnknown {
			return loaderResourceUnknown
		}
		return state
	}
	if e.loaderResourcesUnknown {
		return loaderResourceUnknown
	}
	return loaderResourceAbsent
}

func (e *Engine) updateAdditionalResourceState(name string, reader expr.Reader, args []model.ExprID) {
	if name == "DT_ROW_ADD" || name == "DT_ROW_REMOVE" || name == "DT_ROW_SET" || name == "DT_COLUMN_ADD" || name == "DT_CLEAR" {
		if key, ok := loaderResourceKeyWithPrefix("dt:", reader, args); ok {
			e.loaderResources["dtshape:"+key] = loaderResourceUnknown
			if name == "DT_COLUMN_ADD" || name == "DT_CLEAR" {
				e.loaderResources["dtcolumns:"+key] = loaderResourceUnknown
			}
		} else {
			e.loaderResourcesUnknown = true
		}
	}
	if name == "DT_COLUMN_REMOVE" {
		if key, ok := loaderResourceKeyWithPrefix("dt:", reader, args); ok {
			e.loaderResources["dtcolumns:"+key] = loaderResourceUnknown
		} else {
			e.loaderResourcesUnknown = true
		}
	}
	family, state, recognized := additionalResourceCreationState(name)
	switch name {
	case "MAP_RELEASE", "GDISPOSE":
		family, state, recognized = additionalResourceFamily(name), loaderResourceAbsent, true
	}
	if !recognized || len(args) == 0 {
		return
	}
	node, ok := reader.Expr(args[0])
	if !ok {
		e.loaderResourcesUnknown = true
		return
	}
	var value string
	switch node.Kind {
	case model.ExprString:
		if node.FormattedDynamic() {
			e.loaderResourcesUnknown = true
			return
		}
		value = reader.Symbol(node.Symbol())
	case model.ExprInteger:
		value = strconv.Itoa(node.Integer())
	default:
		e.loaderResourcesUnknown = true
		return
	}
	key := family + value
	if isGraphicsCreation(name) {
		if e.additionalResourceState(name, reader, args) == loaderResourcePresent {
			state = loaderResourcePresent
		} else {
			state = graphicsCreationState(name, reader, args, e.drawingMode)
		}
	}
	e.loaderResources[key] = state
}

func xmlInlineResourceName(name string, count int) bool {
	if !strings.HasPrefix(name, "XML_") || strings.HasSuffix(name, "_BYNAME") {
		return false
	}
	return name != "XML_REPLACE" || count != 2
}

func loaderResourceKey(name string, reader expr.Reader, args []model.ExprID) (string, bool) {
	if len(args) == 0 {
		return "", false
	}
	node, ok := reader.Expr(args[0])
	if !ok {
		return "", false
	}
	prefix := ""
	switch name {
	case "XML_GET", "XML_GET_BYNAME", "XML_SET", "XML_SET_BYNAME", "XML_REPLACE", "XML_REPLACE_BYNAME", "XML_ADDNODE", "XML_ADDNODE_BYNAME", "XML_REMOVENODE", "XML_REMOVENODE_BYNAME", "XML_ADDATTRIBUTE", "XML_ADDATTRIBUTE_BYNAME", "XML_REMOVEATTRIBUTE", "XML_REMOVEATTRIBUTE_BYNAME":
		prefix = "xml:"
	case "DT_CELL_GET", "DT_CELL_GETS", "DT_CELL_ISNULL", "DT_COLUMN_ADD", "DT_TOXML", "DT_SELECT", "DT_ROW_REMOVE":
		prefix = "dt:"
	default:
		return "", false
	}
	switch node.Kind {
	case model.ExprInteger:
		return prefix + strconv.Itoa(node.Integer()), true
	case model.ExprString:
		if node.FormattedDynamic() {
			return "", false
		}
		return prefix + reader.Symbol(node.Symbol()), true
	default:
		return "", false
	}
}

func (e *Engine) updateLoaderResourceState(name string, reader expr.Reader, args []model.ExprID) {
	var family string
	var present, absent bool
	switch name {
	case "XML_DOCUMENT", "DT_CREATE", "DT_FROMXML":
		family, present = "xml:", true
		if name != "XML_DOCUMENT" {
			family = "dt:"
		}
	case "XML_RELEASE", "DT_RELEASE":
		family, absent = "xml:", true
		if name == "DT_RELEASE" {
			family = "dt:"
		}
	default:
		return
	}
	key, ok := loaderResourceKeyWithPrefix(family, reader, args)
	if !ok {
		e.loaderResourcesUnknown = true
		return
	}
	if present {
		previous, existed := e.loaderResources[key]
		_, state, ok := additionalResourceCreationState(name)
		if !ok {
			state = loaderResourceUnknown
		}
		if name == "XML_DOCUMENT" && len(args) > 1 {
			if document, found := reader.Expr(args[1]); found && document.Kind == model.ExprString && !document.FormattedDynamic() && literal.XMLDocumentValid(reader.Symbol(document.Symbol())) {
				state = loaderResourcePresent
			} else if existed && previous == loaderResourcePresent && !e.loaderResourcesUnknown {
				state = loaderResourcePresent
			}
		}
		e.loaderResources[key] = state
		if name == "DT_CREATE" {
			if !existed || previous == loaderResourceAbsent {
				e.loaderResources["dtshape:"+key] = loaderResourcePresent
				e.loaderResources["dtcolumns:"+key] = loaderResourcePresent
			} else {
				e.loaderResources["dtshape:"+key] = loaderResourceUnknown
				e.loaderResources["dtcolumns:"+key] = loaderResourceUnknown
			}
		} else if name == "DT_FROMXML" {
			e.loaderResources["dtshape:"+key] = loaderResourceUnknown
			e.loaderResources["dtcolumns:"+key] = loaderResourceUnknown
		}
	} else if absent {
		e.loaderResources[key] = loaderResourceAbsent
		e.loaderResources["dtshape:"+key] = loaderResourceAbsent
		e.loaderResources["dtcolumns:"+key] = loaderResourceAbsent
	}
}

func (e *Engine) dtTableShapeState(reader expr.Reader, args []model.ExprID) loaderResourceState {
	key, ok := loaderResourceKeyWithPrefix("dt:", reader, args)
	if !ok || e.loaderResourcesUnknown {
		return loaderResourceUnknown
	}
	if state, exists := e.loaderResources["dtshape:"+key]; exists {
		return state
	}
	return loaderResourceUnknown
}

func loaderResourceKeyWithPrefix(prefix string, reader expr.Reader, args []model.ExprID) (string, bool) {
	if len(args) == 0 {
		return "", false
	}
	node, ok := reader.Expr(args[0])
	if !ok {
		return "", false
	}
	switch node.Kind {
	case model.ExprInteger:
		return prefix + strconv.Itoa(node.Integer()), true
	case model.ExprString:
		if node.FormattedDynamic() {
			return "", false
		}
		return prefix + reader.Symbol(node.Symbol()), true
	default:
		return "", false
	}
}

func loaderBuiltinArgumentOrder(name string, count int) []int {
	return NativeLoaderArgumentOrder(name, count)
}

func loaderNumericDomainCall(name string, count int) bool {
	switch name {
	case "ABS", "SQRT", "CBRT", "LOG", "LOG10":
		return count == 1
	case "GETBIT", "POWER":
		return count == 2
	}
	return false
}

func loaderNumericDomain(name string, args []expr.Result) int {
	index := 0
	if name == "GETBIT" {
		index = 1
	}
	if !args[index].Known {
		return 2
	}
	value := args[index].Value
	switch name {
	case "ABS":
		if value == expr.MinInteger() {
			return 1
		}
	case "SQRT", "CBRT":
		if value < 0 {
			return 1
		}
	case "LOG", "LOG10":
		if value <= 0 {
			return 1
		}
	case "GETBIT":
		if value < 0 || value > 63 {
			return 1
		}
	case "POWER":
		if !args[1].Known {
			return 2
		}
		result := math.Pow(float64(value), float64(args[1].Value))
		if math.IsNaN(result) || math.IsInf(result, 0) || result >= float64(expr.MaxInteger()) || result <= float64(expr.MinInteger()) {
			return 1
		}
	}
	return 0
}

func loaderPureCallCompletes(name string, reader expr.Reader, args []model.ExprID) bool {
	switch name {
	case "RAND":
		if len(args) == 1 {
			bound, known := loaderPureInteger(reader, args[0])
			return known && bound > 0 && int64(bound) <= 1<<31-1
		}
	case "SIGN", "MAX", "MIN", "LIMIT", "INRANGE", "STRLENS", "STRLENSU", "STRLEN", "GETNUM", "ERDNAME":
		return true
	case "TOSTR":
		if len(args) == 1 {
			return true
		}
		if len(args) == 2 {
			format, ok := reader.Expr(args[1])
			if ok && format.Kind == model.ExprString && !format.FormattedDynamic() {
				_, valid := loaderDecimalFormat(0, reader.Symbol(format.Symbol()))
				return valid
			}
		}
	}
	return false
}
